import page from './page.html';
import {DurableObject} from 'cloudflare:workers';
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
  if(!env.UPLOAD||!env.PIN||!env.DEVICE)return reply(503);
  const vault=env.VAULT.getByName('private');
  if(path==='/fin/sync'&&req.method==='PUT'){
   if(!matches(req.headers.get('Authorization'),'Bearer '+env.UPLOAD))return reply(403);
   const data=await req.json().catch(()=>null);
   if(!data||!['iv','body','box'].every(k=>typeof data[k]==='string'&&/^[A-Za-z0-9+/]+=*$/.test(data[k]))||data.iv.length!==16||data.box.length!==512||data.body.length>1800000||data.body.length<1000)return reply(400);
   return reply(await vault.store({iv:data.iv,box:data.box,body:data.body}));
  }
  if(path!=='/fin/open'||req.method!=='POST'||req.headers.get('Origin')!==url.origin)return reply(403);
  if(req.headers.get('Content-Type')!=='application/json'||Number(req.headers.get('Content-Length'))>512)return reply(400);
  const input=await req.json().catch(()=>null);
  if(!matches(input?.device,env.DEVICE))return reply(403);
  const result=await vault.unlock(input.pin);
  return reply(result.status,result.body,'application/json');
 }
};
export class Vault extends DurableObject {
 async store(data){
  await this.ctx.storage.put('sealed',{...data,updated:Date.now()});
  return 200;
 }
 async unlock(pin){
  return this.ctx.storage.transaction(async tx=>{
   const now=Date.now(), attempts=(await tx.get('fails')||[]).filter(t=>now-t<900000);
   if(attempts.length>=5)return {status:429};
   if(!matches(pin,this.env.PIN)){
    await tx.put('fails',[...attempts,now]);
    return {status:403};
   }
   await tx.delete('fails');
   const packet=await tx.get('sealed');
   return packet?{status:200,body:JSON.stringify(packet)}:{status:503};
  });
 }
}
