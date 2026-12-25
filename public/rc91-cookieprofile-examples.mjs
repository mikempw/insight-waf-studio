// Synthetic profile names only. No cookie values or external resources.
import {persistenceExamples} from './rc91-persistence-examples.mjs';
export function cookieprofileExamples(){
 const out=[],profile='/Common/stick91_browser';
 for(const group of ['http','https']){
  const service=persistenceExamples().find(row=>row.id===group+'-cookie').text
   .replace('persist { /Common/cookie','persist { '+profile);
  function add(id,label,settings,edit=text=>text){
   const text=edit('ltm persistence cookie '+profile+' { defaults-from /Common/cookie '+settings+' }\n'+service);
   out.push(Object.freeze({id:group+'-'+id,text,group,label}));
  }
  const name=' cookie-name ShopRoute';
  for(const method of ['insert','rewrite','passive','hash']){
   const plain='method '+method, named=plain+name;
   add(method,method+' with a named cookie',named);
   add(method+'-implicit',method+' without an explicit name',plain);
   add(method+'-none',method+' with name none',plain+' cookie-name none');
   add(method+'-mirror',method+' with mirroring',named+' mirror enabled');
   add(method+'-flags',method+' with Secure and HttpOnly',named+' secure enabled httponly enabled');
   add(method+'-clear',method+' without Secure or HttpOnly',named+' secure disabled httponly disabled');
   add(method+'-slice',method+' with offset 1 and length 8',named+' hash-offset 1 hash-length 8');
  }
  const insert='method insert'+name,hash='method hash'+name;
  for(const [field,value] of [
   ['hash-offset','0'],['hash-offset','-1'],['hash-offset','65536'],['hash-offset','4294967296'],
   ['hash-length','0'],['hash-length','-1'],['hash-length','65536'],['hash-length','4294967296']
  ])add(field+'-'+value,field+' '+value,hash+' '+field+' '+value);
  add('unknown','Unknown method','method replace'+name);
  add('secure','Only Secure enabled',insert+' secure enabled');
  add('httponly','Only HttpOnly enabled',insert+' httponly enabled');
  add('badsecure','Unsupported Secure setting',insert+' secure invalid');
  add('badhttp','Unsupported HttpOnly setting',insert+' httponly invalid');
  add('badmirror','Unsupported mirroring setting',hash+' mirror invalid');
  add('repeat','Repeated method',insert+' method passive');
  add('missing','Missing parent',insert,s=>s.replace('/Common/cookie','/Common/stick91_absent'));
  add('wrong','Source address parent',insert,s=>s.replace('/Common/cookie','/Common/source_addr'));
  add('detached','Missing profile reference',insert,s=>s.replace('persist { '+profile,'persist { /Common/stick91_absent'));
  add('nohttp','No HTTP profile',insert,s=>s.replace('/Common/http { } ',''));
  add('fallback','Source address fallback',insert,s=>s.replace(' source-address-translation',' fallback-persistence /Common/source_addr source-address-translation'));
 }
 return Object.freeze(out);
}
