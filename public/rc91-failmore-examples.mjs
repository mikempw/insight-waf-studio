// Second, independently named declaration set for the prediction trial.
import {failoverExamples} from './rc91-failover-examples.mjs';
export function failmoreExamples(){
 const cases=failoverExamples(),out=[];
 for(const group of ['dns','ltm','waf']){
  for(const key of ['standard','reverse-members','west-first','sparse','derived','legacy','empty-prober','unknown-dc','bad-probe','missing-profile']){
   const row=cases.find(x=>x.id===group+'-failover-'+key);
   const text=row.text.replaceAll('site91_','site91_other_')
    .replace('site91.example.invalid','site91.alt.example.invalid')
    .replaceAll('198.51.100.11','198.51.100.12')
    .replaceAll('203.0.113.53:53','203.0.113.105:53')
    .replaceAll('192.0.2.111','192.0.2.121')
    .replaceAll(':443 ',':9443 ').replace('ttl 5 ','ttl 15 ')
    .replace('member-order 3 ', 'member-order 4 ');
   out.push(Object.freeze({group,id:group+'-failmore-'+key,text}));
  }
 }
 return Object.freeze(out);
}
