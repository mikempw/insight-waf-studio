// Each example includes its own two-site publication. The DNS transport
// profile and query listeners are independent of the published web address.
import {sitesExamples} from './rc91-sites-examples.mjs';
export function queriesExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[],sites=sitesExamples();
 for(const group of ['dns','ltm','waf']){
  const service=sites.find(r=>r.id===group+'-standard').text;
  const name='/Common/site91_query',builtin='/Common/dns';
  const profile='ltm profile dns '+name+' { defaults-from '+builtin+' }';
  const listen=(proto,attached=proto,dns=name,port=53)=>
   'ltm virtual /Common/site91_listener_'+proto+' { destination /Common/203.0.113.53:'+port+
   ' ip-protocol '+proto+' profiles { /Common/'+attached+' { } '+dns+' { } } }';
  const tcp=listen('tcp'),udp=listen('udp');
  const add=(id,label,...lines)=>rows.push(Object.freeze({
   id:group+'-query-'+id,group,label,text:service+lines.join('\n')+'\n'
  }));
  add('both','UDP and TCP DNS listeners',profile,udp,tcp);
  add('udp','UDP listener only',profile,udp);
  add('tcp','TCP listener only',profile,tcp);
  add('builtins','Use the built-in DNS profile',listen('tcp','tcp',builtin),listen('udp','udp',builtin));
  add('late','Create the DNS profile last',udp,tcp,profile);
  add('missing','Missing DNS profile',udp,tcp);
  add('parent','Missing DNS parent',profile.replace(builtin,'/Common/site91_unknown'),udp,tcp);
  add('tcp-udp','UDP profile on TCP listener',profile,udp,listen('tcp','udp'));
  add('udp-tcp','TCP profile on UDP listener',profile,listen('udp','tcp'),tcp);
  add('duplicate','Two TCP listeners on one endpoint',profile,tcp,tcp.replace('listener_tcp','listener_second'));
  add('shift','Move the UDP port to 5353',profile,listen('udp','udp',name,5353),tcp);
  add('alternate','Use a different UDP endpoint',profile,udp.replace('203.0.113.53:','203.0.113.54:'),tcp);
 }
 return Object.freeze(rows);
}
