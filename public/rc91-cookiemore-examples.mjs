import {cookieprofileExamples} from './rc91-cookieprofile-examples.mjs';
// Alternative service and cookie names, endpoints and explicit settings.
export function cookiemoreExamples(){
 const out=[];
 for(const group of ['http','https']){
  const template=cookieprofileExamples().find(r=>r.id===group+'-insert').text
   .replaceAll('stick91_','stick91_other_').replace('198.51.100.99','198.51.100.103')
   .replaceAll('192.0.2.81','192.0.2.91').replaceAll('192.0.2.82','192.0.2.92').replaceAll(':8080',':8082');
  const add=(key,label,fix=null,implicit=false)=>{
   const text=(implicit?template.replace('defaults-from /Common/cookie ',''):template).replace('method insert cookie-name ShopRoute',label);
   out.push(Object.freeze({id:group+'-extra-'+key,group,label,text,fix:fix?group+'-extra-'+fix:null}));
  };
  for(const method of ['insert','hash','passive','rewrite']){
   const clause='method '+method+' cookie-name Service_Route';
   add(method,clause);
   add(method+'-mirror',clause+' mirror disabled');
   add(method+'-flags',clause+' secure disabled httponly enabled');
  }
  const hash='method hash cookie-name Service_Route';
  add('offset',hash+' hash-offset 2 hash-length 16');
  add('offset-invalid',hash+' hash-offset -9 hash-length 16','offset');
  add('length-invalid',hash+' hash-offset 2 hash-length 4294967298','offset');
  add('hash-no-name','method hash','hash');
  add('passive-none','method passive cookie-name none','passive');
  add('hash-implicit-parent','method hash','hash',true);
  add('passive-implicit-parent','method passive','passive',true);
  add('mirror-insert','method insert cookie-name Service_Route mirror enabled','insert');
  add('large',hash+' hash-length 65535');
  add('over',hash+' hash-length 66000','offset');
  add('bad-method','method invalid cookie-name Service_Route','insert');
  add('bad-http','method insert cookie-name Service_Route httponly yes','insert');
  add('bad-secure','method insert cookie-name Service_Route secure yes','insert');
  add('duplicate','method insert cookie-name Service_Route method rewrite','insert');
 }
 return Object.freeze(out);
}
