import page from './page.html';

const headers = {
 'Cache-Control':'private, no-store',
 'X-Robots-Tag':'noindex, nofollow, noarchive',
 'Referrer-Policy':'no-referrer',
 'X-Content-Type-Options':'nosniff',
 'Content-Security-Policy':"default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
};
function reply(status,body='',type='text/plain'){
 return new Response(body,{status,headers:{...headers,'Content-Type':type+'; charset=utf-8'}});
}
const encoder=new TextEncoder();
function matches(a,b){
 if(typeof a!=='string'||!b||typeof b!=='string')return false;
 const x=encoder.encode(a),y=encoder.encode(b);
 return x.length===y.length&&crypto.subtle.timingSafeEqual(x,y);
}
export default {
 async fetch(req,env){
  const url=new URL(req.url), path=url.pathname;
  if(url.origin!=='https://jacobyuryev.com')return reply(404);
  if(['/fin','/fin/'].includes(path)&&req.method==='GET')return reply(200,page,'text/html');
  const db=env.VAULT;
  if(path==='/fin/sync' && req.method==='PUT'){
   if(!env.UPLOAD || !matches(req.headers.get('Authorization'),'Bearer '+env.UPLOAD))return reply(403);
   const {iv,box,body}=await req.json().catch(()=>null)||{};
   if(![iv,box,body].every(v=>typeof v==='string'&&/^[a-zA-Z0-9+/]+=*$/.test(v))||iv.length!==16||box.length!==344||body.length<1000||body.length>1800000)return reply(400);
   const result=await db.prepare('UPDATE pinvault SET packet=? WHERE id=1').bind(JSON.stringify({iv,box,body,updated:Date.now()})).run();
   return reply(result.meta.changes===1?200:503);
  }
  if(path!=='/fin/open'||req.method!=='POST'||req.headers.get('Origin')!==url.origin||req.headers.get('Content-Type')!=='application/json'||Number(req.headers.get('Content-Length'))>512)return reply(403);
  const {pin,resume,remember,forget}=await req.json().catch(()=>null)||{};
  const C=crypto.subtle,bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0)),b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
  const hash=async s=>Array.from(new Uint8Array(await C.digest('SHA-256',encoder.encode(s))),x=>x.toString(16).padStart(2,'0')).join('');
  const sql=q=>db.prepare(q);
  const ua=req.headers.get('User-Agent')||'';
  const slot=/iPhone/.test(ua)?'iPhone':/Macintosh/.test(ua)&&!/Mobile/.test(ua)?'Mac':'';
  const token=(req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('__Host-ledger='))?.slice('__Host-ledger='.length)||'';
  const cookie=(v,age)=>'__Host-ledger='+v+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age;
  const send=(obj,header)=>{const out=reply(200,JSON.stringify(obj),'application/json');if(header)out.headers.set('Set-Cookie',header);return out};
  const wrapKey=v=>C.importKey('raw',bytes(v),'AES-GCM',false,['encrypt','decrypt']);
  await sql('CREATE TABLE IF NOT EXISTS browsers(slot TEXT PRIMARY KEY,digest TEXT,expires INTEGER,iv TEXT,box TEXT)').run();
  let raw,packet,header;
  if(forget===true){
   await sql('DELETE FROM browsers WHERE digest=?').bind(await hash(token)).run();
   return send({},cookie('',0));
  }
  if(resume===true){
   if(!slot)return send({});
   const session=await sql('SELECT digest,iv,box FROM browsers WHERE slot=? AND expires>?').bind(slot,Date.now()).first();
   if(!session)return send({slot});
   if(!token||session.digest!==await hash(token))return send({});
   raw=await C.decrypt({name:'AES-GCM',iv:bytes(session.iv)},await wrapKey(token),bytes(session.box));
   packet=await sql('SELECT packet FROM pinvault WHERE id=1').first('packet');
  }else{
  if(typeof pin!=='string'||!/^[0-9]{4}$/.test(pin))return reply(403);
  const now=Date.now(),cut=now-900000;
  // Reserve each attempt atomically before trying to unwrap the server key.
  const row=await db.prepare('UPDATE pinvault SET fails=CASE WHEN last<? THEN 1 ELSE fails+1 END,last=? WHERE id=1 AND (fails<5 OR last<?) RETURNING wrapped,salt,packet').bind(cut,now,cut).first();
  if(!row)return reply(429);
  const salt=bytes(row.salt);
  const base=await C.importKey('raw',encoder.encode(pin),'PBKDF2',false,['deriveKey']);
  const k=await C.deriveKey({name:'PBKDF2',salt,iterations:100000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
  try{raw=await C.decrypt({name:'AES-GCM',iv:salt.slice(0,12)},k,bytes(row.wrapped))}catch{return reply(403)}
  await db.prepare('UPDATE pinvault SET fails=0 WHERE id=1 AND last=?').bind(now).run();
   packet=row.packet;
   if(remember===true&&slot&&packet){
    const v=b64(crypto.getRandomValues(new Uint8Array(32))),nonce=crypto.getRandomValues(new Uint8Array(12)),age=15552000;
    const box=b64(await C.encrypt({name:'AES-GCM',iv:nonce},await wrapKey(v),raw));
    const saved=await sql('INSERT INTO browsers(slot,digest,expires,iv,box) VALUES(?,?,?,?,?) ON CONFLICT(slot) DO UPDATE SET digest=excluded.digest,expires=excluded.expires,iv=excluded.iv,box=excluded.box WHERE browsers.expires<=?').bind(slot,await hash(v),Date.now()+age*1000,b64(nonce),box,Date.now()).run();
    if(saved.meta.changes===1)header=cookie(v,age);
   }
  }
  if(!packet)return reply(503);
  const {iv,box,body,updated}=JSON.parse(packet);
  const priv=await C.importKey('pkcs8',raw,{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt']);
  const key=await C.importKey('raw',await C.decrypt('RSA-OAEP',priv,bytes(box)),'AES-GCM',false,['decrypt']);
  const data=JSON.parse(new TextDecoder().decode(await C.decrypt({name:'AES-GCM',iv:bytes(iv)},key,bytes(body))));
  return send({updated,data,trusted:!!header||resume===true},header);
 }
};
