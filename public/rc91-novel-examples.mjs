// Deterministic variations on the six two-member SNAT service templates.
// No addresses, object names or options are supplied by the caller.
import {snatExamples} from './rc91-snat-examples.mjs';

export function novelExamples(){
 if(arguments.length)throw Error('Fixed examples only.');
 const variants=new Set(['pool','automap','none','single','late','missing','no-pool',
  'empty','duplicate','domain','ipv6','unknown-domain']);
 const rows=[];
 for(const {id,group,label,text} of snatExamples()){
  const key=id.slice(group.length+1);
  if(!variants.has(key))continue;
  const i=rows.length;
  const prefix=['edge','web_tier','api'][i%3]+(i+1)+'_';
  const vip='198.51.100.'+(i+1);
  const backend='192.0.2.',egress='203.0.113.';
  const hosts={81:backend+(2*i+1),82:backend+(2*i+2),25:egress+(2*i+1),26:egress+(2*i+2)};
  const change=text.replaceAll('/Common/snat91_','/Common/'+prefix)
   .replace(/198\.51\.100\.100:(80|443) /,vip+':'+(8101+i)+' ')
   .replaceAll(':8080 ',':'+(9101+i)+' ')
   .replace(/\b192\.0\.2\.(81|82|25|26)\b/g,(_,n)=>hosts[n]);
  rows.push(Object.freeze({id:group+'-novel-'+key,group,label,text:change}));
 }
 return Object.freeze(rows);
}
