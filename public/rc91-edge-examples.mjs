// One publication and two DNS transports. Vary one dependency or path at a time.
import {queriesExamples} from './rc91-queries-examples.mjs';

export function edgeExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const source=queriesExamples().find(row=>row.id==='waf-query-both').text.replaceAll('site91','edge91');
 const filter='/Common/edge91_filter';
 const rows=[];
 for(const group of ['enforced','staged','shared']){
  const shared=group==='shared';
  const field=group==='staged'?'fw-staged-policy':'fw-enforced-policy';
  const attach=field+' '+filter;
  const allow=protocol=>'clients_'+protocol+' { action accept ip-protocol '+protocol+' source { addresses { 192.0.2.8 } } }';
  const deny=protocol=>'otherwise_'+protocol+' { action drop ip-protocol '+protocol+' }';
  const rules=[allow('tcp'),deny('tcp')];
  if(shared)rules.push(allow('udp'),deny('udp'));
  const policy='security firewall policy '+filter+' { rules { '+rules.join(' ')+' } }';
  const standard=source.split('\n').map(line=>{
   if(line.startsWith('ltm virtual /Common/edge91_vip '))return policy+'\n'+line.replace(' profiles ',' '+attach+' profiles ');
   if(shared&&line.startsWith('ltm virtual '))return line.replace(' profiles ',' '+attach+' profiles ');
   return line;
  }).join('\n');
  function add(key,label,from,to){
   const text=from?standard.replace(from,to):standard;
   if(from&&text===standard)throw Error('Missing field '+key);
   rows.push(Object.freeze({id:group+'-'+key,group,label,text,repair:from?group+'-standard':null}));
  }
  add('standard','Allow the selected client before dropping other traffic');
  add('order','Drop TCP before the client exception',rules.slice(0,2).join(' '),deny('tcp')+' '+allow('tcp'));
  add('disabled','Disable the client exception','action accept ip-protocol tcp','action accept ip-protocol tcp status disabled');
  add('broader','Include the restricted client in a subnet','192.0.2.8 }','192.0.2.8/31 }');
  add('dns-only','Limit the TCP exception to DNS','ip-protocol tcp source','ip-protocol tcp destination { ports { 53 } } source');
  add('web-only','Limit the TCP exception to HTTPS','ip-protocol tcp source','ip-protocol tcp destination { ports { 443 } } source');
  add('range','Allow the TCP port range from DNS through HTTPS','ip-protocol tcp source','ip-protocol tcp destination { ports { 53-443 } } source');
  add('reverse-range','Reverse the bounds of the TCP port range','ip-protocol tcp source','ip-protocol tcp destination { ports { 443-53 } } source');
  add('no-filter','Reference an undeclared web firewall policy',attach,attach+'_absent');
  add('bad-action','Misspell the decisive accept action','action accept ','action accept-decisive ');
  add('no-guard','Reference an undeclared WAF policy','asm enable policy /Common/edge91_guard','asm enable policy /Common/edge91_absent');
  add('no-security','Remove the web security profile','/Common/websecurity { } ','');
  add('no-http','Remove the HTTP profile','/Common/http { } ','');
  add('no-tls','Remove client TLS from port 443',' /Common/clientssl { context clientside }','');
  add('wrong-side','Apply client TLS on the server side','context clientside','context serverside');
  add('no-origin','Reference an undeclared origin pool','tcp pool /Common/edge91_origin ','tcp pool /Common/edge91_unknown ');
  add('service-port','Move the local listener away from the monitored port','198.51.100.111:443','198.51.100.111:8443');
  add('no-service','Reference an undeclared east service','east_host:edge91_east_service','east_host:edge91_missing');
  add('no-dns-pool','Point the wide IP at an undeclared pool','pools { /Common/edge91_pool','pools { /Common/edge91_missing');
  add('no-monitor','Reference an undeclared east monitor','monitor /Common/edge91_tcp','monitor /Common/edge91_missing');
  add('udp-tcp','Attach TCP to the UDP listener','/Common/udp { }','/Common/tcp { }');
  add('udp-port','Move UDP queries away from port 53','203.0.113.53:53 ip-protocol udp','203.0.113.53:5353 ip-protocol udp');
  add('no-dns-profile','Reference an undeclared UDP DNS profile','/Common/edge91_query { }','/Common/edge91_missing { }');
  if(shared){
   add('udp-source','Allow only the second client over UDP',allow('udp'),allow('udp').replace('192.0.2.8','192.0.2.9'));
   add('udp-first','Drop UDP before the client exception',allow('udp')+' '+deny('udp'),deny('udp')+' '+allow('udp'));
   add('udp-staged','Stage the UDP policy while enforcing TCP','ip-protocol udp '+attach,'ip-protocol udp fw-staged-policy '+filter);
   add('udp-filter','Reference an undeclared UDP firewall policy','ip-protocol udp '+attach,'ip-protocol udp '+attach+'_missing');
   add('tcp-filter','Reference an undeclared TCP DNS firewall policy','203.0.113.53:53 ip-protocol tcp '+attach,'203.0.113.53:53 ip-protocol tcp '+attach+'_missing');
  }
 }
 return Object.freeze(rows);
}
