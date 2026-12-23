import page from './page.html';

const headers = {
 'Cache-Control':'private, no-store',
 'X-Robots-Tag':'noindex, nofollow, noarchive',
 'Referrer-Policy':'no-referrer',
 'X-Content-Type-Options':'nosniff',
 'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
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
  const {pin}=await req.json().catch(()=>null)||{};
  if(typeof pin!=='string'||!/^[0-9]{4}$/.test(pin))return reply(403);
  const now=Date.now(),cut=now-900000;
  // Reserve each attempt atomically before trying to unwrap the server key.
  const row=await db.prepare('UPDATE pinvault SET fails=CASE WHEN last<? THEN 1 ELSE fails+1 END,last=? WHERE id=1 AND (fails<5 OR last<?) RETURNING wrapped,salt,packet').bind(cut,now,cut).first();
  if(!row)return reply(429);
  const C=crypto.subtle,bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0)),salt=bytes(row.salt);
  const base=await C.importKey('raw',encoder.encode(pin),'PBKDF2',false,['deriveKey']);
  const k=await C.deriveKey({name:'PBKDF2',salt,iterations:100000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
  let raw;
  try{raw=await C.decrypt({name:'AES-GCM',iv:salt.slice(0,12)},k,bytes(row.wrapped))}catch{return reply(403)}
  await db.prepare('UPDATE pinvault SET fails=0 WHERE id=1 AND last=?').bind(now).run();
  if(!row.packet)return reply(503);
  const {iv,box,body,updated}=JSON.parse(row.packet);
  const priv=await C.importKey('pkcs8',raw,{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt']);
  const key=await C.importKey('raw',await C.decrypt('RSA-OAEP',priv,bytes(box)),'AES-GCM',false,['decrypt']);
  const data=JSON.parse(new TextDecoder().decode(await C.decrypt({name:'AES-GCM',iv:bytes(iv)},key,bytes(body))));
  return reply(200,JSON.stringify({updated,data}),'application/json');
 }
};
