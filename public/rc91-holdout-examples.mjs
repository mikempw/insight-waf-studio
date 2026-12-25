// Independent holdout. Rotate documentation networks and service ports,
// reverse the backend and translation addresses, and vary the option mix.
import {snatExamples} from './rc91-snat-examples.mjs';

export function holdoutExamples(){
 if(arguments.length)throw Error('Fixed examples only.');
 const variants=new Set(['pool','omitted','late','missing','no-pool','pool-only',
  'auto-pool','none-pool','empty','ipv6','mixed','unknown-domain']);
 const rows=[];
 for(const {id,group,label,text} of snatExamples()){
  const key=id.slice(group.length+1);
  if(!variants.has(key))continue;
  const i=rows.length;
  const prefix=['branch_','gateway','Svc_'][i%3]+(200+i)+'_';
  const vip='203.0.113.'+(250-i);
  const backend='198.51.100.',egress='192.0.2.';
  const hosts={81:backend+(250-2*i),82:backend+(249-2*i),25:egress+(250-2*i),26:egress+(249-2*i)};
  const change=text.replaceAll('/Common/snat91_','/Common/'+prefix)
   .replace(/198\.51\.100\.100:(80|443) /,vip+':'+(14001+17*i)+' ')
   .replaceAll(':8080 ',':'+(32001+71*i)+' ')
   .replace(/\b192\.0\.2\.(81|82|25|26)\b/g,(_,n)=>hosts[n]);
  rows.push(Object.freeze({id:group+'-holdout-'+key,group,label,text:change}));
 }
 return Object.freeze(rows);
}
