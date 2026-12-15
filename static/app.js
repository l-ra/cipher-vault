'use strict';
const $=id=>document.getElementById(id), enc=new TextEncoder(), decoder=new TextDecoder('utf-8',{fatal:true});
let profile=null,record=null,recordCursor=null,versionCursor=null,initialized=false;
const P=()=>'/api/v1/profiles/'+encodeURIComponent(profile), A=()=>'/api/v1/admin/profiles/'+encodeURIComponent(profile), R=()=>P()+'/records/'+encodeURIComponent(record);
function status(s,bad=false){$('status').textContent=s;$('status').classList.toggle('error',bad)}
function action(id,fn,event='click'){ $(id).addEventListener(event,async e=>{e.preventDefault();try{await fn(e)}catch(err){status(err.message,true)}}) }
async function api(path,method='GET',data){let headers={'X-CV-CSRF':'1'};if(data!==undefined)headers['Content-Type']='application/json';let res=await fetch(path,{method,headers,body:data===undefined?undefined:JSON.stringify(data),credentials:'same-origin',cache:'no-store'});if(!res.ok){let msg;try{msg=(await res.json()).error}catch{}throw Error(msg||`HTTP ${res.status}`)}return res}
const j=async (...args)=>(await api(...args)).json();
function el(tag,txt){let e=document.createElement(tag);if(txt!==undefined)e.textContent=txt;return e}
function btn(txt,fn){let b=el('button',txt);b.type='button';b.className='secondary';b.addEventListener('click',async()=>{try{await fn()}catch(err){status(err.message,true)}});return b}
function item(parent,title,sub,buttons=[]){let div=el('div'), t=el('div');div.className='item';t.append(el('strong',title),el('div',sub));div.append(t,...buttons);$(parent).append(div)}
function download(data,name,type='application/octet-stream'){let u=URL.createObjectURL(new Blob([data],{type})),a=el('a');a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1000)}
function b64(a){let s='';a=new Uint8Array(a);for(let i=0;i<a.length;i+=32768)s+=String.fromCharCode(...a.subarray(i,i+32768));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
function unb64(s){if(typeof s!=='string'||!/^[A-Za-z0-9_-]*$/.test(s))throw Error('Neplatné base64url');let a=Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));if(b64(a)!==s)throw Error('Neplatné base64url');return a}
function concat(...arrays){let r=new Uint8Array(arrays.reduce((s,a)=>s+a.length,0)),i=0;for(let a of arrays){r.set(a,i);i+=a.length}return r}
async function kid(k){return b64(await crypto.subtle.digest('SHA-256',enc.encode(JSON.stringify({e:k.e,kty:k.kty,n:k.n}))))}
async function encrypt(data,keys){if(!keys.length)throw Error('Profil nemá aktivní klíče');let cek=crypto.getRandomValues(new Uint8Array(32)),iv=crypto.getRandomValues(new Uint8Array(12)),prot=b64(enc.encode(JSON.stringify({enc:'A256GCM',alg:'RSA-OAEP-256'}))),aes=await crypto.subtle.importKey('raw',cek,'AES-GCM',false,['encrypt']);try{let ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(prot),tagLength:128},aes,data));let recipients=[],seen=new Set();for(let key of keys){let id=await kid(key);if(seen.has(id))continue;seen.add(id);let pub=await crypto.subtle.importKey('jwk',{kty:key.kty,n:key.n,e:key.e},{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);let ek=await crypto.subtle.encrypt({name:'RSA-OAEP'},pub,cek);recipients.push({header:{kid:id},encrypted_key:b64(ek)})}return {protected:prot,recipients,iv:b64(iv),ciphertext:b64(ct.slice(0,-16)),tag:b64(ct.slice(-16))}}finally{cek.fill(0)}}
async function decrypt(o,k){let p=JSON.parse(decoder.decode(unb64(o.protected)));if(p.enc!=='A256GCM'||p.zip||p.crit)throw Error('Nepodporovaný formát JWE');let id=await kid(k),r=o.recipients.find(r=>({...p,...o.unprotected,...r.header}).kid===id);if(!r)throw Error('Soukromý klíč není mezi příjemci');let h={...p,...o.unprotected,...r.header};if(h.alg!=='RSA-OAEP-256'||h.zip||h.crit)throw Error('Nepodporovaný algoritmus');let priv=await crypto.subtle.importKey('jwk',k,{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt']);let cek=new Uint8Array(await crypto.subtle.decrypt({name:'RSA-OAEP'},priv,unb64(r.encrypted_key)));try{if(cek.length!==32)throw Error('Neplatný CEK');let aes=await crypto.subtle.importKey('raw',cek,'AES-GCM',false,['decrypt']);return await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(o.iv),additionalData:enc.encode(o.protected+(o.aad!==undefined?'.'+o.aad:'')),tagLength:128},aes,concat(unb64(o.ciphertext),unb64(o.tag)))}finally{cek.fill(0)}}
async function load(){let s=await j('/api/v1/auth/status');initialized=s.initialized;$('auth').hidden=!!s.admin;$('admin').hidden=!s.admin;$('logout').hidden=!s.admin;$('identity').textContent=s.admin||'';$('bootstrapLabel').hidden=initialized;$('authTitle').textContent=initialized?'Přihlášení':'První administrátor';if(s.admin){await refreshProfiles();await refreshAdmins()}}
async function refreshProfiles(){let {profiles}=await j('/api/v1/admin/profiles');$('profiles').replaceChildren();for(let p of profiles)item('profiles',p.id,'',[btn('Otevřít',()=>openProfile(p.id))])}
async function refreshAdmins(){let {admins}=await j('/api/v1/admin/admins');$('admins').replaceChildren();for(let a of admins)item('admins',a,'')}
async function openProfile(id){profile=id;record=null;$('profilePanel').hidden=false;$('versionPanel').hidden=true;$('profileTitle').textContent=id;$('secret').hidden=true;$('secret').textContent='';$('privateKey').value='';await refreshKeys();await refreshRecords()}
async function refreshKeys(){let {keys}=await j(A()+'/keys');$('keys').replaceChildren();for(let k of keys)item('keys',k.kid,k.active?'Aktivní · RSA':'Neaktivní · historický',k.active?[btn('Deaktivovat',async()=>{if(confirm('Klíč nebude vyžadován u nových verzí. Pokračovat?')){await j(A()+'/keys/'+k.kid,'DELETE');await refreshKeys()}})]:[])}
function deleteButton(label, profileId, recordId, version = null) {
  const button = el('button', label);
  button.type = 'button';
  button.className = 'danger';
  const target = version === null
    ? `záznam „${recordId}“ se všemi verzemi`
    : `verzi ${version} záznamu „${recordId}“`;
  button.setAttribute('aria-label', 'Smazat ' + target);
  button.addEventListener('click', async () => {
    if (!confirm(`Trvale smazat ${target} v profilu „${profileId}“?`)) return;

    const path = '/api/v1/admin/profiles/' + encodeURIComponent(profileId)
      + '/records/' + encodeURIComponent(recordId)
      + (version === null ? '' : '/versions/' + version);
    button.disabled = true;
    try {
      await j(path, 'DELETE');
      if (profile === profileId && record === recordId) {
        const remaining = version === null ? 0 : await refreshVersions();
        if (remaining === 0 && profile === profileId && record === recordId) {
          record = null;
          versionCursor = null;
          $('versionPanel').hidden = true;
          $('versions').replaceChildren();
          $('privateKey').value = '';
        }
      }
      if (profile === profileId) await refreshRecords();
      status(version === null ? 'Záznam se všemi verzemi byl smazán.' : `Verze ${version} byla smazána.`);
    } catch (error) {
      status(error.message, true);
    } finally {
      button.disabled = false;
    }
  });
  return button;
}

async function refreshRecords(more = false) {
  const profileId = profile;
  const path = P() + '/records' + (more && recordCursor ? '?after=' + encodeURIComponent(recordCursor) : '');
  const {records, next_after} = await j(path);
  if (profile !== profileId) return;
  if (!more) $('records').replaceChildren();
  for (const entry of records) {
    item('records', entry.record, `${entry.versions} verzí · ${entry.updated}`, [
      btn('Verze', () => openRecord(entry.record)),
      deleteButton('Smazat záznam', profileId, entry.record),
    ]);
  }
  recordCursor = next_after;
  $('moreRecords').hidden = !recordCursor;
}

async function openRecord(r){record=r;$('versionPanel').hidden=false;$('versionTitle').textContent='Verze · '+r;$('privateKey').value='';await refreshVersions()}

async function refreshVersions(more = false) {
  const profileId = profile;
  const recordId = record;
  const {versions, next_after} = await j(R() + '/versions' + (more && versionCursor ? '?after=' + versionCursor : ''));
  if (profile !== profileId || record !== recordId) return;
  if (!more) $('versions').replaceChildren();
  for (const entry of versions) {
    const suffix = '/versions/' + entry.version;
    item('versions', `Verze ${entry.version}`, `${entry.created} · ${Math.round(entry.size / 1024)} KiB`, [
      btn('JWE', () => getData(suffix, false)),
      btn('Dešifrovat', () => getData(suffix, true)),
      deleteButton('Smazat verzi', profileId, recordId, entry.version),
    ]);
  }
  versionCursor = next_after;
  $('moreVersions').hidden = !versionCursor;
  return versions.length;
}
async function getData(suffix='',plain=false){let key;if(plain){let f=$('privateKey').files[0];if(!f)throw Error('Vyberte soukromý JWK');key=JSON.parse(await f.text())}let res=await api(R()+suffix),v=res.headers.get('X-Record-Version'),name=record+'-v'+v;if(plain){let bytes=await decrypt(await res.json(),key);download(bytes,name+'.bin');$('privateKey').value='';status('Dešifrováno lokálně.')}else download(await res.arrayBuffer(),name+'.jwe.json','application/jose+json')}
action('login',async()=>{let name=$('user').value,password=$('password').value;if(!initialized)await j('/api/v1/auth/bootstrap','POST',{name,password,token:$('bootstrap').value});$('bootstrap').value='';await j('/api/v1/auth/login','POST',{name,password});$('password').value='';await load();status('Přihlášeno.')},'submit');
action('logout',async()=>{await j('/api/v1/auth/logout','POST');location.reload()});
action('newProfile',async()=>{let p=await j('/api/v1/admin/profiles','POST',{id:$('profileName').value});$('profileName').value='';await refreshProfiles();await openProfile(p.id);$('secret').textContent=p.secret;$('secret').hidden=false;status('Profil vytvořen. Zkopírujte tajemství.')},'submit');
action('newAdmin',async()=>{await j('/api/v1/admin/admins','POST',{name:$('newUser').value,password:$('newPassword').value});$('newPassword').value='';$('newUser').value='';await refreshAdmins();status('Administrátor přidán.')},'submit');
action('rotate',async()=>{if(!confirm('Zneplatnit dosavadní tajemství?'))return;let p=await j(A()+'/secret','POST');$('secret').textContent=p.secret;$('secret').hidden=false;status('Tajemství změněno.')});
action('generate',async()=>{let target=A();status('Generování RSA klíče…');let pair=await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt']);let pub=await crypto.subtle.exportKey('jwk',pair.publicKey),priv=await crypto.subtle.exportKey('jwk',pair.privateKey);pub.kid=priv.kid=await kid(pub);download(JSON.stringify(priv,null,2),priv.kid+'.private.jwk','application/json');await j(target+'/keys','POST',pub);await refreshKeys();status('Soukromý JWK stažen; veřejný klíč uložen.')});
action('publicKey',async()=>{let f=$('publicKey').files[0];if(!f)return;let k=JSON.parse(await f.text());if(['d','p','q','dp','dq','qi','oth','k'].some(x=>x in k))throw Error('Soukromý klíč nelze importovat do profilu');await j(A()+'/keys','POST',k);$('publicKey').value='';await refreshKeys();status('Veřejný klíč uložen.')},'change');
action('upload',async()=>{let f=$('uploadFile').files[0];if(!f)throw Error('Vyberte soubor');let rid=$('record').value,path=P()+'/records/'+encodeURIComponent(rid);let data;if($('mode').value==='encrypt'){if(f.size>11*1024*1024)throw Error('Maximální velikost vstupního souboru je 11 MiB');let extra=JSON.parse($('extra').value||'[]');if(!Array.isArray(extra))throw Error('Dodatečné klíče musí být pole');let {keys}=await j(P()+'/keys');data=await encrypt(await f.arrayBuffer(),[...keys,...extra])}else{if(f.size>16*1024*1024)throw Error('Maximální velikost JWE je 16 MiB');data=JSON.parse(await f.text())}let v=await j(path,'POST',data);$('uploadFile').value='';await refreshRecords();status('Uložena verze '+v.version+'.')},'submit');
action('refresh',()=>refreshRecords());action('moreRecords',()=>refreshRecords(true));action('moreVersions',()=>refreshVersions(true));action('latest',()=>getData());action('decryptLatest',()=>getData('',true));action('atDownload',()=>{let t=$('at').value;if(!t)throw Error('Vyberte čas');return getData('?at='+encodeURIComponent(new Date(t).toISOString()))});
load().catch(e=>status(e.message,true));
