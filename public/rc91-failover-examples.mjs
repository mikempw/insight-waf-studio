// Fixed DNS services. Site servers and query listeners are different objects.
import {sitesExamples} from './rc91-sites-examples.mjs';
import {queriesExamples} from './rc91-queries-examples.mjs';

export function failoverExamples(){
 const rows=[],sites=sitesExamples(),queries=queriesExamples();
 for(const group of ['dns','ltm','waf']){
  const find=key=>sites.find(r=>r.id===group+'-'+key).text;
  const prober=find('prober').split('\n').find(line=>line.startsWith('gtm server /Common/site91_prober '));
  const listeners=key=>queries.find(r=>r.id===group+'-query-'+key).text.slice(find('standard').length);
  const base=find('prober'),both=listeners('builtins');
  const add=(key,label,service=base,query=both)=>rows.push(Object.freeze({
   id:group+'-failover-'+key,group,label,text:service+query
  }));
  add('standard','Prefer east with a local prober');
  for(const key of ['west-first','reverse-members','duplicate-order','duplicate-member','monitorless','missing-monitor','missing-server','wrong-member','missing-pool','round-robin','mismatch-port']){
   const row=sites.find(r=>r.id===group+'-'+key);
   add(key,row.label,row.text.replace('gtm monitor tcp ',prober+'\ngtm monitor tcp ').replace(
    /^gtm server \/Common\/site91_east_host /m,line=>key==='missing-monitor'?prober+'\n'+line:line));
  }
  add('alternate-port','Probe both sites on port 8443',base.replaceAll(/(destination 198\.51\.100\.11[12]):443/g,'$1:8443'));
  const order=(key,label,value)=>add(key,label,base.replace('member-order 1',value));
  order('sparse','Leave a gap in site order','member-order 3');
  order('legacy','Use order on a pool member','order 1');
  order('negative','Negative site order','member-order -1');
  add('empty-prober','No address on the local prober',base.replace('addresses { 198.51.100.110 }','addresses { }'));
  add('unknown-dc','Unknown data center for the prober',base.replace('datacenter /Common/site91_east product bigip','datacenter /Common/site91_absent product bigip'));
  add('bad-probe','Unknown west monitor',base.replace('198.51.100.112:443 monitor /Common/site91_tcp','198.51.100.112:443 monitor /Common/site91_absent'));
  add('missing-profile','Missing DNS profile on both listeners',base,listeners('missing'));
  add('derived','Inherit the DNS profile',base,listeners('both'));
  add('no-prober','No local prober with a five-minute TTL',find('standard').replace('ttl 5 ','ttl 300 '));
 }
 return Object.freeze(rows);
}
