// Each profile is attached to a complete two-member service.
import {derivedExamples} from './rc91-derived-examples.mjs';
export function sourcemaskExamples(){
 const out=[];
 for(const group of ['http','tcp']){
  const base=derivedExamples().find(r=>r.id===group+'-custom-source').text;
  function add(id,label,options,edit=text=>text){
   const text=edit(base.replace('defaults-from /Common/source_addr }','defaults-from /Common/source_addr '+options+' }'));
   out.push(Object.freeze({id:group+'-'+id,text,group,label}));
  }
  for(const [id,mask] of [
   ['host','255.255.255.255'],['subnet','255.255.255.0'],['half','255.255.255.128'],
   ['quarter','255.255.255.192'],['pair','255.255.255.254'],['sixteen','255.255.0.0'],
   ['zero','0.0.0.0'],['split','255.0.255.0'],['inverse','0.0.0.255'],
   ['width','24'],['cidr','/24'],['ipv6','ffff:ffff:ffff:ffff::'],['v6host','ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
   ['invalid','255.255.256.0'],['blank','none'],['word','network']
  ])add(id,'Mask '+mask,'mask '+mask+' timeout 180');
  const subnet='mask 255.255.255.0';
  add('inherited','Inherit the timeout',subnet);
  add('default-mask','Inherit the mask','timeout 180');
  for(const timeout of ['0','1','60','3600','65535','65536','86400','2147483647','2147483648','4294967295','4294967296','-1','indefinite','immediate','disabled','default','bad'])
   add('timeout-'+timeout,'Timeout '+timeout,subnet+' timeout '+timeout);
  const normal=subnet+' timeout 180';
  add('reverse','Timeout before mask','timeout 180 '+subnet);
  add('repeat','Two different masks',normal+' mask 255.255.255.255');
  add('twice','Two timeouts',normal+' timeout 60');
  add('missing','Unknown parent',normal,s=>s.replace('/Common/source_addr','/Common/stick91_absent'));
  add('wrong','Cookie parent',normal,s=>s.replace('/Common/source_addr','/Common/cookie'));
  add('no-parent','No explicit parent',normal,s=>s.replace('defaults-from /Common/source_addr ',''));
  add('detached','Missing persistence reference',normal,s=>s.replace('persist { /Common/stick91_client','persist { /Common/stick91_absent'));
  add('fallback','Fallback only',normal,s=>s.replace('persist { /Common/stick91_client { default yes } }','fallback-persistence /Common/stick91_client'));
  add('both','Default and fallback are identical',normal,s=>s.replace(' source-address-translation',' fallback-persistence /Common/stick91_client source-address-translation'));
 }
 return Object.freeze(out);
}
