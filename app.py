"""CipherVault reference implementation. Run with python app.py (local development)."""
import base64, datetime as dt, hashlib, hmac, json, os, re, secrets, sqlite3, sys
from pathlib import Path
from urllib.parse import parse_qs
from http.cookies import SimpleCookie
from wsgiref.simple_server import make_server, WSGIServer
from socketserver import ThreadingMixIn

ROOT=Path(__file__).resolve().parent
DB=os.environ.get('CV_DB',str(ROOT/'vault.sqlite3'))
LIMIT=16*1024*1024
SECURE=os.environ.get('CV_SECURE_COOKIE','0')=='1'
ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
B64=re.compile(r'^[A-Za-z0-9_-]*$')
class Error(Exception):
 def __init__(self,status,msg): self.status,self.msg=status,msg

def need(ok,msg,status=400):
 if not ok: raise Error(status,msg)
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def dec(s):
 need(isinstance(s,str) and B64.fullmatch(s),'Invalid base64url')
 try: v=base64.b64decode(s+'='*(-len(s)%4),altchars=b'-_',validate=True)
 except Exception: raise Error(400,'Invalid base64url')
 need(b64(v)==s,'Noncanonical base64url'); return v
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def now(): return dt.datetime.now(dt.timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
def jsonload(s):
 def unique(pairs):
  out={}
  for k,v in pairs:
   need(k not in out,'Duplicate JSON member'); out[k]=v
  return out
 try: return json.loads(s,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
 except (ValueError,UnicodeError,RecursionError): raise Error(400,'Invalid JSON')
def ident(s): need(isinstance(s,str) and ID.fullmatch(s),'Invalid identifier'); return s
def pw_hash(p,salt): return hashlib.scrypt(p.encode(),salt=bytes.fromhex(salt),n=32768,r=8,p=1,maxmem=64*1024*1024).hex()
def password(p): need(isinstance(p,str) and 14<=len(p)<=256,'Password must have 14–256 characters'); return p

def db():
 c=sqlite3.connect(DB,timeout=15); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c

def init():
 with db() as c:
  c.executescript('''PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS admins(name TEXT PRIMARY KEY,salt TEXT NOT NULL,hash TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,admin TEXT REFERENCES admins(name),expires TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS profiles(id TEXT PRIMARY KEY,secret TEXT NOT NULL,created TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS keys(profile TEXT REFERENCES profiles(id),kid TEXT,jwk TEXT,active INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(profile,kid));
 CREATE TABLE IF NOT EXISTS versions(profile TEXT REFERENCES profiles(id),record TEXT,version INTEGER,created TEXT,body BLOB,sha256 TEXT,PRIMARY KEY(profile,record,version));
 CREATE INDEX IF NOT EXISTS versions_time ON versions(profile,record,created,version);
 BEGIN IMMEDIATE;
 CREATE TABLE IF NOT EXISTS record_heads(
  profile TEXT REFERENCES profiles(id),record TEXT,version INTEGER NOT NULL,created TEXT NOT NULL,PRIMARY KEY(profile,record)
 );
 INSERT INTO record_heads SELECT profile,record,MAX(version),MAX(created) FROM versions
  WHERE NOT EXISTS (SELECT 1 FROM record_heads) GROUP BY profile,record;
 CREATE TRIGGER IF NOT EXISTS retain_record_head AFTER INSERT ON versions BEGIN
  INSERT INTO record_heads VALUES(NEW.profile,NEW.record,NEW.version,NEW.created)
   ON CONFLICT(profile,record) DO UPDATE SET version=excluded.version,created=excluded.created;
 END;
 COMMIT;''')

def jwk_public(j):
 need(isinstance(j,dict) and j.get('kty')=='RSA','RSA public JWK required')
 need(not any(k in j for k in ('d','p','q','dp','dq','qi','oth','k')),'Private key material is forbidden')
 n,e=dec(j.get('n')),dec(j.get('e')); bits=int.from_bytes(n,'big').bit_length(); exponent=int.from_bytes(e,'big')
 need(n and e and n[0]!=0 and e[0]!=0 and 2048<=bits<=4096 and exponent==65537 and n[-1]%2==1,'RSA 2048–4096 bits and exponent 65537 required')
 canonical={k:j[k] for k in ('e','kty','n')}
 kid=b64(hashlib.sha256(json.dumps(canonical,sort_keys=True,separators=(',',':')).encode()).digest())
 return dict(canonical,kid=kid,alg='RSA-OAEP-256',use='enc')

def validate_jwe(o,required):
 need(isinstance(o,dict) and set(o)<= {'protected','unprotected','recipients','iv','ciphertext','tag','aad'},'JWE General JSON required')
 p=jsonload(dec(o.get('protected'))); need(isinstance(p,dict) and p.get('enc')=='A256GCM','Protected enc must be A256GCM')
 shared=o.get('unprotected',{}); need(isinstance(shared,dict) and not set(shared)&set(p),'Overlapping JWE headers')
 common=p|shared
 need(not {'zip','crit'}&set(common),'Unsupported JWE header')
 need(len(dec(o.get('iv')))==12 and len(dec(o.get('tag')))==16,'Invalid GCM IV or tag')
 dec(o.get('ciphertext'))
 if 'aad' in o: dec(o['aad'])
 rr=o.get('recipients'); need(isinstance(rr,list) and 1<=len(rr)<=64,'1–64 recipients required')
 kids=set()
 for r in rr:
  need(isinstance(r,dict) and set(r)<= {'header','encrypted_key'},'Invalid recipient')
  header=r.get('header',{}); need(isinstance(header,dict) and not set(header)&set(common),'Overlapping recipient headers')
  hdr=common|header; need(not {'zip','crit'}&set(hdr) and hdr.get('alg')=='RSA-OAEP-256','Only RSA-OAEP-256 supported')
  kid=ident(hdr.get('kid')); need(kid not in kids,'Duplicate recipient kid'); kids.add(kid)
  ek=dec(r.get('encrypted_key')); need(256<=len(ek)<=512,'Invalid encrypted key size')
  if kid in required: need(len(ek)==required[kid],'Encrypted key size does not match profile key')
 need(set(required)<=kids,'Missing active profile recipient',409)

def cookie_admin(c,e):
 try:
  cookie=SimpleCookie(e.get('HTTP_COOKIE','')); token=cookie['cv_session'].value
  r=c.execute('SELECT admin FROM sessions WHERE token=? AND expires>?',(digest(token),now())).fetchone(); return r['admin'] if r else None
 except Exception: return None

def profile_auth(c,e,pid,admin):
 r=c.execute('SELECT * FROM profiles WHERE id=?',(pid,)).fetchone()
 auth=e.get('HTTP_AUTHORIZATION',''); secret=auth[7:] if auth.startswith('Bearer ') else ''
 if not admin:
  need(r is not None and hmac.compare_digest(r['secret'],digest(secret)), 'Invalid profile credentials',401)
 need(r is not None,'Profile not found',404); return r

def keys(c,pid,active=True):
 return [json.loads(r['jwk'])|({'active':bool(r['active'])} if not active else {}) for r in c.execute('SELECT jwk,active FROM keys WHERE profile=? '+('AND active=1 ' if active else '')+'ORDER BY kid',(pid,))]

def body(e):
 try: n=int(e.get('CONTENT_LENGTH') or '0')
 except ValueError: raise Error(400,'Invalid Content-Length')
 need(0<n<=LIMIT,'Body required; maximum 16 MiB',413)
 data=e['wsgi.input'].read(n); need(len(data)==n,'Truncated body')
 o=jsonload(data); need(isinstance(o,dict),'JSON object required'); return o,data

def response(obj,status=200,headers=None): return status,'application/json; charset=utf-8',json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode(),headers or []
def raw(data,ctype='application/jose+json',headers=None): return 200,ctype,data,headers or []
def cookie(token='',age=0): return ('Set-Cookie',f'cv_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}'+('; Secure' if SECURE else ''))
def add_admin(c,name,p):
 name=ident(name); p=password(p); salt=secrets.token_hex(16)
 try: c.execute('INSERT INTO admins VALUES(?,?,?)',(name,salt,pw_hash(p,salt)))
 except sqlite3.IntegrityError: raise Error(409,'Admin already exists')
def metadata(r): return {k:r[k] for k in ('record','version','created','size','sha256')}

def delete_record(c,pid,rid,version):
 sql='DELETE FROM versions WHERE profile=? AND record=?'
 args=[pid,rid]
 if version is not None:
  n=int(version)
  need(0<n<=2**63-1,'Invalid version')
  sql+=' AND version=?'
  args.append(n)
 deleted=c.execute(sql,args).rowcount
 need(deleted,'Version not found' if version is not None else 'Record not found',404)
 return response({'deleted':deleted})

def handle(c,e):
 path=e.get('PATH_INFO','/'); method=e['REQUEST_METHOD']; q=parse_qs(e.get('QUERY_STRING','')); parts=path.strip('/').split('/')
 if method=='GET' and path in ('/','/app.js','/style.css'):
  filename,ctype={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8')}[path]
  return raw((ROOT/'static'/filename).read_bytes(),ctype)
 need(parts[:2]==['api','v1'],'Not found',404)
 admin=cookie_admin(c,e)
 if method not in ('GET','HEAD') and (admin or parts[2:3] in (['auth'],['admin'])):
  need(e.get('HTTP_X_CV_CSRF')=='1','Missing CSRF header',403)
 if parts[2:]==['auth','status'] and method=='GET':
  return response({'admin':admin,'initialized':bool(c.execute('SELECT 1 FROM admins LIMIT 1').fetchone())})
 if parts[2:]==['auth','bootstrap'] and method=='POST':
  o,_=body(e); bootstrap=os.environ.get('CV_BOOTSTRAP_TOKEN','')
  need(len(bootstrap)>=24 and isinstance(o.get('token'),str) and hmac.compare_digest(digest(bootstrap),digest(o['token'])),'Invalid bootstrap token',403)
  c.execute('BEGIN IMMEDIATE'); need(not c.execute('SELECT 1 FROM admins LIMIT 1').fetchone(),'Already initialized',409); add_admin(c,o.get('name'),o.get('password')); c.commit(); return response({'created':True},201)
 if parts[2:]==['auth','login'] and method=='POST':
  o,_=body(e); p=o.get('password'); need(isinstance(p,str) and len(p)<=256,'Invalid credentials',401)
  r=c.execute('SELECT * FROM admins WHERE name=?',(str(o.get('name','')),)).fetchone()
  hashed=pw_hash(p,r['salt'] if r else '0'*32); need(r is not None and hmac.compare_digest(r['hash'],hashed),'Invalid credentials',401)
  token=secrets.token_urlsafe(32); expiry=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=8)).isoformat(timespec='microseconds').replace('+00:00','Z')
  c.execute('DELETE FROM sessions WHERE expires<=?',(now(),)); c.execute('INSERT INTO sessions VALUES(?,?,?)',(digest(token),r['name'],expiry)); return response({'admin':r['name']},headers=[cookie(token,28800)])
 if parts[2:]==['auth','logout'] and method=='POST':
  if admin:
   co=SimpleCookie(e.get('HTTP_COOKIE','')); c.execute('DELETE FROM sessions WHERE token=?',(digest(co['cv_session'].value),))
  return response({'ok':True},headers=[cookie()])
 if parts[2:3]==['admin']:
  need(admin,'Admin authentication required',401)
  if parts[3:]==['admins']:
   if method=='GET': return response({'admins':[r[0] for r in c.execute('SELECT name FROM admins ORDER BY name')]})
   if method=='POST':
    o,_=body(e); add_admin(c,o.get('name'),o.get('password')); return response({'created':True},201)
  if parts[3:]==['profiles']:
   if method=='GET': return response({'profiles':[dict(r) for r in c.execute('SELECT id,created FROM profiles ORDER BY id')]})
   if method=='POST':
    o,_=body(e); pid=ident(o.get('id')); secret=secrets.token_urlsafe(32)
    try: c.execute('INSERT INTO profiles VALUES(?,?,?)',(pid,digest(secret),now()))
    except sqlite3.IntegrityError: raise Error(409,'Profile exists')
    return response({'id':pid,'secret':secret},201)
  if len(parts)>=5 and parts[3]=='profiles':
   pid=ident(parts[4]); profile_auth(c,e,pid,admin)
   if parts[5:]==['secret'] and method=='POST':
    secret=secrets.token_urlsafe(32); c.execute('UPDATE profiles SET secret=? WHERE id=?',(digest(secret),pid)); return response({'secret':secret})
   if parts[5:]==['keys']:
    if method=='GET': return response({'keys':keys(c,pid,False)})
    if method=='POST':
     o,_=body(e); j=jwk_public(o)
     c.execute('INSERT INTO keys VALUES(?,?,?,1) ON CONFLICT(profile,kid) DO UPDATE SET active=1',(pid,j['kid'],json.dumps(j))); return response(j,201)
   if len(parts)==7 and parts[5]=='keys' and method=='DELETE':
    kid=ident(parts[6]); r=c.execute('UPDATE keys SET active=0 WHERE profile=? AND kid=?',(pid,kid)); need(r.rowcount,'Key not found',404); return response({'ok':True})
   if method=='DELETE' and parts[5:6]==['records']:
    if len(parts)==7 or (len(parts)==9 and parts[7]=='versions'):
     return delete_record(c,pid,ident(parts[6]),parts[8] if len(parts)==9 else None)
 if len(parts)>=4 and parts[2]=='profiles':
  pid=ident(parts[3]); profile_auth(c,e,pid,admin)
  if parts[4:]==['keys'] and method=='GET': return response({'keys':keys(c,pid)})
  if parts[4:]==['records'] and method=='GET':
   after=q.get('after',[''])[0]; limit=int(q.get('limit',['100'])[0]); need(1<=limit<=500,'Limit 1–500')
   rr=c.execute('SELECT record,COUNT(*) AS versions,MAX(version) AS latest,MAX(created) AS updated FROM versions WHERE profile=? AND record>? GROUP BY record ORDER BY record LIMIT ?',(pid,after,limit+1)).fetchall()
   return response({'records':[dict(r) for r in rr[:limit]],'next_after':rr[limit-1]['record'] if len(rr)>limit else None})
  if len(parts)>=6 and parts[4]=='records':
   rid=ident(parts[5]); base=(pid,rid)
   if len(parts)==6 and method=='POST':
    o,data=body(e); c.execute('BEGIN IMMEDIATE'); profile_auth(c,e,pid,admin)
    kk=keys(c,pid); need(kk,'Profile has no active key',409); validate_jwe(o,{k['kid']:len(dec(k['n'])) for k in kk})
    head=c.execute('SELECT version,created FROM record_heads WHERE profile=? AND record=?',base).fetchone()
    v=head['version']+1 if head else 1
    t=now(); prev=head['created'] if head else None
    if prev and t<=prev: t=(dt.datetime.fromisoformat(prev.replace('Z','+00:00'))+dt.timedelta(microseconds=1)).isoformat(timespec='microseconds').replace('+00:00','Z')
    sha=hashlib.sha256(data).hexdigest(); c.execute('INSERT INTO versions VALUES(?,?,?,?,?,?)',(*base,v,t,data,sha)); return response({'record':rid,'version':v,'created':t,'size':len(data),'sha256':sha},201)
   if parts[6:]==['versions'] and method=='GET':
    after=int(q.get('after',['0'])[0]); limit=int(q.get('limit',['100'])[0]); need(after>=0 and 1<=limit<=500,'Invalid pagination')
    rr=c.execute('SELECT record,version,created,length(body) AS size,sha256 FROM versions WHERE profile=? AND record=? AND version>? ORDER BY version LIMIT ?',(*base,after,limit+1)).fetchall()
    return response({'versions':[metadata(r) for r in rr[:limit]],'next_after':rr[limit-1]['version'] if len(rr)>limit else None})
   if method=='GET' and (len(parts)==6 or (len(parts)==8 and parts[6]=='versions')):
    sql='SELECT * FROM versions WHERE profile=? AND record=?'; args=list(base)
    if len(parts)==8:
     v=int(parts[7]); need(v>0,'Invalid version'); sql+=' AND version=?'; args.append(v)
    elif 'at' in q:
     stamp=dt.datetime.fromisoformat(q['at'][0].replace('Z','+00:00')); need(stamp.tzinfo is not None,'Timestamp must include timezone'); sql+=' AND created<=?'; args.append(stamp.astimezone(dt.timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z'))
    r=c.execute(sql+' ORDER BY version DESC LIMIT 1',args).fetchone(); need(r,'Version not found',404)
    return raw(r['body'],headers=[('X-Record-Version',str(r['version'])),('X-Record-Created',r['created']),('ETag','"'+r['sha256']+'"')])
 raise Error(404,'Not found')

STATUS={200:'OK',201:'Created',400:'Bad Request',401:'Unauthorized',403:'Forbidden',404:'Not Found',409:'Conflict',413:'Payload Too Large',500:'Internal Server Error'}
def application(e,start):
 try:
  with db() as c: result=handle(c,e)
 except Error as ex: result=response({'error':ex.msg},ex.status)
 except (ValueError,OverflowError,TypeError): result=response({'error':'Invalid request'},400)
 except Exception as ex:
  print('Internal error:',type(ex).__name__,file=sys.stderr); result=response({'error':'Internal error'},500)
 status,ctype,data,headers=result
 start(f'{status} {STATUS[status]}',[('Content-Type',ctype),('Content-Length',str(len(data))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),*headers]); return [data]

init()
class Threaded(ThreadingMixIn,WSGIServer): daemon_threads=True
if __name__=='__main__':
 host=os.environ.get('CV_HOST','127.0.0.1'); port=int(os.environ.get('CV_PORT','8080')); print(f'CipherVault: http://{host}:{port}')
 with make_server(host,port,application,server_class=Threaded) as srv: srv.serve_forever()
