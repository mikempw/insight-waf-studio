// Different profile names, listener and destinations from the first trial.
// Each refusal control has a nearby alternative with the same application.
import {sourcemaskExamples} from './rc91-sourcemask-examples.mjs';
export function sourcemoreExamples(){
 const out=[];
 for(const group of ['http','tcp']){
  const template=sourcemaskExamples().find(r=>r.id===group+'-subnet').text
   .replaceAll('stick91_', 'stick91_other_').replaceAll('192.0.2.81','192.0.2.141').replaceAll('192.0.2.82','192.0.2.142')
   .replace('198.51.100.99','198.51.100.101').replaceAll(':8080',':8081');
  const add=(id,value,fix=null,cookie=false)=>{
   const change=template.replace('mask 255.255.255.0 timeout 180',value);
   const text=cookie?change.replace('persist { /Common/stick91_other_client { default yes } }','persist { /Common/cookie { default yes } } fallback-persistence /Common/stick91_other_client'):change;
   out.push(Object.freeze({id:group+'-more-'+id,group,label:value,text,fix:fix?group+'-more-'+fix:null}));
  };
  for(const [width,mask] of [[32,'255.255.255.255'],[31,'255.255.255.254'],[30,'255.255.255.252'],[29,'255.255.255.248'],[28,'255.255.255.240'],[23,'255.255.254.0'],[19,'255.255.224.0'],[8,'255.0.0.0'],[1,'128.0.0.0']]){
   add('prefix'+width,'mask '+mask+' timeout 300');
  }
  const mask='mask 255.255.255.248 ';
  add('reverse','timeout 300 mask 255.255.255.248');
  add('octet','mask 255.255.255.300 timeout 300','prefix29');
  add('name','mask custom timeout 300','prefix29');
  add('width','mask /29 timeout 300','prefix29');
  add('short',mask+'timeout 7');
  add('negative',mask+'timeout -7','short');
  add('invalid-timeout',mask+'timeout unavailable','prefix29');
  if(group==='http'){
   add('cookie',mask+'timeout 300',null,true);
   add('cookie-bad','mask 255.255.255.300 timeout 300','cookie',true);
  }
  add('split','mask 255.255.252.128 timeout 300','prefix29');
  add('zero',mask+'timeout 0','prefix29');
  add('indefinite',mask+'timeout indefinite');
  add('max',mask+'timeout 4294967295');
  add('oversize',mask+'timeout 4294967297','prefix29');
 }
 return Object.freeze(out);
}
