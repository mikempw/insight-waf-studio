// Fixed synthetic DNS service proposals for an empty provisioned lab, never applied.
import {createHash} from 'node:crypto';
const digest=s=>createHash('sha256').update(s).digest('hex');
export const combined=[];
export const controls=[];
function add(module,lines){
 const text=lines.join('\n')+'\n';
 const sha256=digest(text);
 if(text.includes("'")||combined.some(r=>r.sha256===sha256))throw Error('Unexpected combined input '+module);
 const index=combined.length;
 combined.push({module,index,text,sha256});
 return index;
}
for(const type of ['a','aaaa']){
 const addr=type==='a'?'198.51.100.25:53':'2001:db8:10::25.53';
 const vip=type==='a'?'198.51.100.90:443':'2001:db8:10::90.443';
 const backend=type==='a'?'192.0.2.81':'2001:db8:11::81';
 for(const dns of ['builtin','custom'])for(const transport of ['udp','tcp','both'])for(const service of ['tcp','https']){
   const profile=dns==='custom'?'qa_dns':'dns';
   const label=['combined',type,dns,transport,service].join('/');
   const lines=[
     'gtm pool '+type+' /Common/qa_dnspool { }',
     'gtm wideip '+type+' /Common/qa.example.invalid { pools { /Common/qa_dnspool { } } }',
     'ltm node /Common/qa_origin { address '+backend+' }',
     'ltm pool /Common/qa_pool { members { /Common/qa_origin:8443 { address '+backend+' } } monitor /Common/'+service+' }',
     'ltm virtual /Common/qa_service { destination /Common/'+vip+' ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } '+
       (service==='https'?'/Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } ':'')+
       '} source-address-translation { type automap } }',
     ...(dns==='custom'?['ltm profile dns /Common/qa_dns { defaults-from /Common/dns }']:[]),
     ...(transport==='both'?['udp','tcp']:[transport]).map(p=>'ltm virtual /Common/qa_listener_'+p+' { destination /Common/'+addr+' ip-protocol '+p+' profiles { /Common/'+p+' { } /Common/'+profile+' { } } }')
   ];
   const good=add(label,lines);
   if(dns==='custom'&&transport==='both'&&service==='https'){
     for(const [line,ref,reason] of [
       [1,'qa_dnspool','Reference the declared GTM pool of the same record type.'],
       [4,'qa_pool','Attach the declared LTM pool to the application virtual.'],
       [5,'dns','Inherit the custom DNS profile from /Common/dns.'],
       [6,'qa_dns','Attach the declared DNS profile to the UDP virtual.'],
       [7,'qa_dns','Attach the declared DNS profile to the TCP virtual.']
     ]){
       const bad=add(label+'/missing-'+line,lines.with(line,lines[line].replace('/Common/'+ref+' ','/Common/qa_absent ')));
       controls.push({bad,good,reason});
     }
   }
 }
}
export const combinedPin=digest(JSON.stringify(combined));
