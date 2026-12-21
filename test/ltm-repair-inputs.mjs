// Corrections for synthetic inputs only. Never rewrite imported configurations.
export function buildRepairs({serviceCases,variantCases,webCases},sha){
const originals=new Map([...serviceCases,...variantCases,...webCases].map(row=>[row.module,row]));
const get=id=>originals.get(id).text;
const corrections=[];
const distinct=new Map();
function repair(id,reason,text){
 const original=originals.get(id);
 if(!text||text===original.text||text.includes("'")||!text.endsWith('\n'))throw Error('Invalid correction '+id);
 const sha256=sha(text);
 if(!distinct.has(sha256))distinct.set(sha256,Object.freeze({module:'repair/'+id,index:0,text,sha256}));
 corrections.push(Object.freeze({id,reason,original:original.sha256,corrected:sha256}));
}
const use=(id,reason,target)=>repair(id,reason,get(target));
const replace=(id,reason,from,to)=>repair(id,reason,get(id).replace(from,to));

use('service/missing-pool','Include the referenced two-member HTTPS pool.','service/https');
replace('service/duplicate-vip','Keep both listeners on distinct addresses.','qa_other { destination /Common/198.51.100.91','qa_other { destination /Common/198.51.100.92');
use('service/duplicate-node','Restore the second node address to match its member.','service/https');
use('service/missing-rule','Declare and attach the HTTP request rule.','service/irule');
use('service/mismatched-member','Match the member to the declared node address.','service/https');
for(const kind of ['node','member']){
 for(const id of ['balance/weighted-least-connections-'+kind,'weighted/'+kind+'-1']){
   use(id,'Set positive connection limits on both '+kind+'s.','weighted/'+kind+'-2');
 }
}
use('balance/invalid-method','Select round robin as a supported method.','service/https');
use('monitor/qa_missing','Use the defined HTTPS monitor.','service/https');
for(const t of [4,5])use('monitor/https-5-'+t,'Keep the interval at 5 and increase timeout to 16.','monitor/https-5-16');
for(const [n,m] of [[0,1],[3,2]])use('monitor/quorum-'+n,'Require '+m+' of the two monitors.','monitor/quorum-'+m);
for(const m of ['tcp','http','https','qa_missing']){
 const monitor=m==='qa_missing'?'https':m;
 use('node-monitor/'+m,'Place the '+monitor+' monitor on the pool with service ports.',monitor==='https'?'service/https':'monitor/'+monitor);
}
use('persist/qa_missing','Restore the cookie persistence profile.','service/https');
for(const key of ['cookie','qa_missing'])use('fallback/'+key,'Keep primary cookies and use source address fallback.','fallback/source_addr');
use('profile/tcp','Add HTTP processing for cookie persistence.','profile/plain');
repair('profile/udp','Use UDP transport and monitor without HTTP cookies.',get('profile/udp')
 .replace('ip-protocol tcp','ip-protocol udp').replace('persist { /Common/cookie { default yes } }','')
 .replace('monitor /Common/https','monitor /Common/udp'));
use('profile/wrongSide','Bind client SSL on the client side.','service/https');
use('profile/missing','Use the existing client SSL profile.','service/https');
repair('profile/http2','Use a dedicated client SSL profile with renegotiation disabled.',
 'ltm profile client-ssl /Common/qa_tls { defaults-from /Common/clientssl renegotiation disabled }\n'+
 get('profile/http2').replace('clientssl','qa_tls'));
replace('profile/fast','Use FastL4 alone for TCP pass-through. Remove TLS termination and cookie processing.',
 /profiles \{ .*?source-address/,'profiles { /Common/fastL4 { } } source-address');
repair('profile/access','Declare an access policy and profile with explicit log settings.',
 'apm policy access-policy /Common/qa_ap { type access-policy }\n'+
 'apm profile access /Common/qa_access { access-policy /Common/qa_ap log-settings { /Common/default-log-setting } }\n'+
 get('profile/access').replace('qa_missing_access','qa_access'));
for(const key of ['unbound','missing'])use('snat/'+key,'Define and reference a two-address SNAT pool.','snat/pool');
for(const [key,bad,value] of [['connection-limit',-1,100],['connection-limit',4294967296,4294967295],['ratio',0,1],['ratio',65536,65535]]){
 use('member/'+key+'-'+bad,'Set member '+key+' to '+value+'.','member/'+key+'-'+value);
}
use('port/65536','Use the highest valid service port.','port/65535');
for(const [id,value] of [
 ['source/192.0.2.1/33','192.0.2.1/32'],['source-extra/192.0.2.1','192.0.2.1/32'],
 ['source-extra/192.0.2.0/0','192.0.2.0/32'],['source-extra/0.0.0.0/33','0.0.0.0/32'],
 ['source-extra/192.0.2.1/24','192.0.2.0/24'],['source-extra/192.0.2.1/255.255.255.0','192.0.2.0/24']
])replace(id,'Use the explicit aligned source '+value+'.',/source [^ ]+ /,'source '+value+' ');
for(const id of ['source/2001:db8::/64','source-extra/2001:db8::/128']){
 replace(id,'Match the IPv6 source with an IPv6 listener.','198.51.100.91:443','2001:db8:1::91.443');
}
use('vlan/missing','Declare the referenced tagged VLAN.','vlan/attached');
use('service-down/invalid','Use reset as the service-down action.','service-down/reset');
use('session/invalid','Keep the member administratively disabled.','session/user-disabled');
use('state/invalid','Set the member explicitly down.','state/user-down');

for(const id of originals.keys()){
 const factor=id.match(/^(web\/)?factor\/([01]{6})$/);
 if(factor){
   const mask=parseInt(factor[2],2);
   const asm=Boolean(mask&32);
   const missingHTTP=!(mask&1)&&(asm||Boolean(mask&8));
   const missingWeb=asm&&!factor[1];
   if(!missingWeb&&!missingHTTP)continue;
   const target=(asm?'web/':'')+'factor/'+(mask|1).toString(2).padStart(6,'0');
   use(id,'Add '+[missingWeb&&'websecurity',missingHTTP&&'HTTP'].filter(Boolean).join(' and ')+'. Preserve the other switches.',target);
   continue;
 }
 const match=id.match(/^(waf|binding|web\/binding)\/(.+)$/);
 if(!match)continue;
 const [,series,key]=match;
 if(series==='web/binding'&&!['missing-policy','no-http','no-controls','no-actions','missing-log','inactive'].includes(key))continue;
 const steps=[];
 if(series==='waf'&&key!=='missing-binding')steps.push('name the rule qa_default');
 if(series!=='web/binding')steps.push('attach websecurity');
 const extra={'missing-policy':'declare the ASM policy','no-http':'include HTTP','no-controls':'include ASM controls',
   'no-actions':'add the ASM enable action','missing-log':'select the existing illegal-request log profile',
   'missing-binding':'include the ASM policy and its binding',inactive:'activate the synthetic policy'};
 if(extra[key])steps.push(extra[key]);
 const target=['no-rule','missing-binding'].includes(key)?'no-rule':['logging','missing-log'].includes(key)?'logging':'attached';
 use(id,steps.join(', ')+'.','web/binding/'+target);
}
for(const key of ['missing-profile','custom-profile']){
 use('web/'+key,'Use the existing websecurity profile instead of referencing a missing profile or creating another default.','web/binding/attached');
}
const repairs=Object.freeze(corrections);
const repairCases=Object.freeze([...distinct.values()]);
const repairDigest=sha(JSON.stringify(repairCases));
return {repairs,repairCases,repairDigest};
}
