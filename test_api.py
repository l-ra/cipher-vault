"""Integration tests: python -m unittest -v test_api (requires cryptography)."""
import os,tempfile,unittest,json,io,hashlib
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
TMP=tempfile.TemporaryDirectory(); os.environ['CV_DB']=TMP.name+'/test.sqlite3'; os.environ['CV_BOOTSTRAP_TOKEN']='test-only-bootstrap-token-very-long'
import app

def call(method,path,obj=None,secret=None,cookie=None,csrf=True):
 path,_,query=path.partition('?'); data=json.dumps(obj).encode() if obj is not None else b''; response={}
 env={'PATH_INFO':path,'QUERY_STRING':query,'REQUEST_METHOD':method,'CONTENT_LENGTH':str(len(data)),'wsgi.input':io.BytesIO(data)}
 if csrf: env['HTTP_X_CV_CSRF']='1'
 if secret: env['HTTP_AUTHORIZATION']='Bearer '+secret
 if cookie: env['HTTP_COOKIE']=cookie
 def start(s,h): response.update(status=int(s.split()[0]),headers=dict(h))
 raw=b''.join(app.application(env,start)); return response['status'],response['headers'],json.loads(raw)
def key():
 p=rsa.generate_private_key(public_exponent=65537,key_size=2048); n=p.public_key().public_numbers(); pub={'kty':'RSA','n':app.b64(n.n.to_bytes(256,'big')),'e':'AQAB'}; return p,pub
def jwe(data,keys):
 cek=os.urandom(32); iv=os.urandom(12); prot=app.b64(b'{"enc":"A256GCM","alg":"RSA-OAEP-256"}'); ct=AESGCM(cek).encrypt(iv,data,prot.encode()); recipients=[]
 for priv,pub in keys:
  wrapped=priv.public_key().encrypt(cek,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)); recipients.append({'header':{'kid':app.jwk_public(pub)['kid']},'encrypted_key':app.b64(wrapped)})
 return dict(protected=prot,recipients=recipients,iv=app.b64(iv),ciphertext=app.b64(ct[:-16]),tag=app.b64(ct[-16:]))
def decrypt(o,priv,idx):
 cek=priv.decrypt(app.dec(o['recipients'][idx]['encrypted_key']),padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)); return AESGCM(cek).decrypt(app.dec(o['iv']),app.dec(o['ciphertext'])+app.dec(o['tag']),o['protected'].encode())
class Integration(unittest.TestCase):
 def test_workflow(self):
  auth={'name':'admin','password':'long-test-password-123'}
  self.assertEqual(call('POST','/api/v1/auth/bootstrap',auth|{'token':'wrong'})[0],403)
  self.assertEqual(call('POST','/api/v1/auth/bootstrap',auth|{'token':os.environ['CV_BOOTSTRAP_TOKEN']})[0],201)
  self.assertEqual(call('POST','/api/v1/auth/bootstrap',auth|{'token':os.environ['CV_BOOTSTRAP_TOKEN']})[0],409)
  code,h,_=call('POST','/api/v1/auth/login',auth); self.assertEqual(code,200); cookie=h['Set-Cookie'].split(';')[0]
  self.assertEqual(call('POST','/api/v1/admin/admins',{'name':'second','password':'other-long-password'},cookie=cookie)[0],201)
  self.assertEqual(call('POST','/api/v1/admin/profiles',{'id':'p'})[0],401)
  _,_,p=call('POST','/api/v1/admin/profiles',{'id':'p'},cookie=cookie); secret=p['secret']; base='/api/v1/profiles/p'; admin='/api/v1/admin/profiles/p'; record=base+'/records/example'
  k1,k2,k3=key(),key(),key()
  for _,pub in (k1,k2): self.assertEqual(call('POST',admin+'/keys',pub,cookie=cookie)[0],201)
  self.assertEqual(call('POST',admin+'/keys',k1[1]|{'d':'secret'},cookie=cookie)[0],400)
  self.assertEqual(call('GET',base+'/keys',secret='bad')[0],401); self.assertEqual(len(call('GET',base+'/keys',secret=secret)[2]['keys']),2)
  data=os.urandom(2*1024*1024); o=jwe(data,[k1,k2,k3]); self.assertEqual(call('POST',record,jwe(b'x',[k1]),secret=secret)[0],409)
  code,_,v1=call('POST',record,o,secret=secret); self.assertEqual(code,201); self.assertEqual(v1['version'],1)
  code,_,v2=call('POST',record,jwe(b'new',[k1,k2]),secret=secret); self.assertEqual(v2['version'],2)
  code,h,old=call('GET',record+'/versions/1',secret=secret); self.assertEqual(h['X-Record-Version'],'1'); self.assertEqual(old,o)
  for idx,k in enumerate([k1,k2,k3]): self.assertEqual(decrypt(old,k[0],idx),data)
  self.assertEqual(call('GET',record+'?at='+v1['created'],secret=secret)[2],o)
  self.assertEqual(call('GET',record+'?at=2000-01-01T00:00:00Z',secret=secret)[0],404)
  self.assertEqual(call('GET',record,secret=secret)[1]['X-Record-Version'],'2')
  self.assertEqual(call('GET',record+'/versions?limit=1',secret=secret)[2]['next_after'],1)
  self.assertEqual(call('GET',base+'/records',secret=secret)[2]['records'][0]['versions'],2)
  code,_,new=call('POST',admin+'/secret',cookie=cookie); self.assertEqual(code,200); self.assertEqual(call('GET',record,secret=secret)[0],401); self.assertEqual(call('GET',record,secret=new['secret'])[0],200)
  self.assertEqual(call('DELETE',admin+'/keys/'+app.jwk_public(k2[1])['kid'],cookie=cookie)[0],200)
  self.assertEqual(call('POST',record,jwe(b'rotated',[k1]),secret=new['secret'])[0],201)
  self.assertEqual(call('POST','/api/v1/auth/logout',cookie=cookie)[0],200); self.assertEqual(call('GET','/api/v1/admin/profiles',cookie=cookie)[0],401)
class RecordDeletion(unittest.TestCase):
 def test_admin_delete_and_keep_version_numbers(self):
  with tempfile.TemporaryDirectory() as directory, patch.object(app,'DB',directory+'/delete.sqlite3'):
   app.init()
   account={'name':'admin','password':'long-test-password-123'}
   self.assertEqual(call('POST','/api/v1/auth/bootstrap',account|{'token':os.environ['CV_BOOTSTRAP_TOKEN']})[0],201)
   _,headers,_=call('POST','/api/v1/auth/login',account)
   cookie=headers['Set-Cookie'].split(';')[0]
   _,_,profile=call('POST','/api/v1/admin/profiles',{'id':'p'},cookie=cookie)
   secret=profile['secret']
   admin='/api/v1/admin/profiles/p'
   record='/api/v1/profiles/p/records/document'
   delete=admin+'/records/document'
   pair=key()
   self.assertEqual(call('POST',admin+'/keys',pair[1],cookie=cookie)[0],201)
   payload=jwe(b'document',[pair])
   status,_,first=call('POST',record,payload,secret=secret)
   self.assertEqual(status,201)
   self.assertEqual(call('POST',record,payload,secret=secret)[2]['version'],2)
   self.assertEqual(call('POST',record+'-other',payload,secret=secret)[0],201)

   # Reopen a database created before record heads were introduced.
   with app.db() as connection:
    connection.executescript('DROP TRIGGER retain_record_head; DROP TABLE record_heads;')
   app.init()

   self.assertEqual(call('DELETE',delete,secret=secret)[0],401)
   self.assertEqual(call('DELETE',delete,cookie=cookie,csrf=False)[0],403)
   self.assertEqual(call('DELETE',delete+'/versions/0',cookie=cookie)[0],400)
   self.assertEqual(call('DELETE',delete+'/versions/2',cookie=cookie)[2],{'deleted':1})
   self.assertEqual(call('GET',record+'/versions/2',secret=secret)[0],404)
   self.assertEqual(call('GET',record,secret=secret)[1]['X-Record-Version'],'1')
   self.assertEqual(call('GET',record+'?at='+first['created'],secret=secret)[0],200)
   self.assertEqual(call('POST',record,payload,secret=secret)[2]['version'],3)
   self.assertEqual(call('DELETE',delete,cookie=cookie)[2],{'deleted':2})
   self.assertEqual(call('DELETE',delete,cookie=cookie)[0],404)
   self.assertEqual(call('GET',record,secret=secret)[0],404)
   self.assertEqual(call('GET',record+'/versions',secret=secret)[2],{'versions':[],'next_after':None})
   self.assertEqual(call('GET',record+'-other',secret=secret)[0],200)
   records=call('GET','/api/v1/profiles/p/records',secret=secret)[2]['records']
   self.assertEqual([entry['record'] for entry in records],['document-other'])
   self.assertEqual(call('POST',record,payload,secret=secret)[2]['version'],4)
   self.assertEqual(call('GET',record+'/versions/1',secret=secret)[0],404)

if __name__=='__main__': unittest.main()
