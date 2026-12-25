// The published service is one complete merge, never a sum of partial
// appliance results. Only the east virtual server has a local web listener.
import {sitesExamples} from './rc91-sites-examples.mjs';
import {queriesExamples} from './rc91-queries-examples.mjs';
import {guardExamples} from './rc91-guard-examples.mjs';
import {wafExamples} from './rc91-waf-examples.mjs';

export function dnswafExamples(){
 if(arguments.length)throw Error('Fixed services only');
 const sites=sitesExamples(),queries=queriesExamples(),guards=guardExamples(),apps=wafExamples();
 const get=(rows,id)=>rows.find(r=>r.id===id).text;
 const original=get(sites,'dns-standard');
 const rows=[];
 for(const group of ['combined','separate','host']){
  const layout=group==='host'?'combined':group;
  const service=get(guards,layout+'-guard-https');
  const add=(key,label,app=service,site='standard',listener='both')=>{
   const publication=get(sites,'dns-'+site);
   const query=get(queries,'dns-query-'+listener);
   if(!query.startsWith(original))throw Error('Unexpected query service');
   if(group==='host')app=app.replace('http-uri path starts-with values { /shop }',
    'http-host host equals values { shop.example.invalid }');
   const dns=(publication+query.slice(original.length)).replaceAll('198.51.100.111','198.51.100.97')
    .replace('site91.example.invalid','shop.example.invalid');
   const text=app+dns;
   rows.push(Object.freeze({id:group+'-'+key,group,key,label,text}));
  };
  add('standard','East HTTPS with WAF and two DNS listeners');
  for(const key of ['mismatch-address','mismatch-port','west-first','east-only','monitorless',
   'missing-dc','missing-monitor','missing-server','missing-virtual','wrong-member','missing-pool']){
   const variant=sites.find(r=>r.id==='dns-'+key);
   add(key,variant.label,service,key);
  }
  for(const key of ['missing','parent','tcp-udp','udp-tcp','duplicate','shift','alternate']){
   const variant=queries.find(r=>r.id==='dns-query-'+key);
   add('query-'+key,variant.label,service,'standard',key);
  }
  add('no-fallback','Omit the unconditional WAF action',get(apps,layout+'-https'));
  add('no-websecurity','Omit the websecurity profile',get(guards,layout+'-guard-https-no-websecurity'));
  add('no-http','Omit the HTTP profile',get(guards,layout+'-guard-https-no-http'));
  add('route-pool','Reference a missing shop pool',get(guards,layout+'-guard-https-missing-pool'));
  add('missing-guard','Reference an absent WAF policy',service.replaceAll('enable policy /Common/waf91_guard','enable policy /Common/waf91_absent'));
  add('missing-front','Attach an absent LTM policy',service.replace('policies { /Common/waf91_front ','policies { /Common/waf91_absent '));
  add('inactive','Inactive WAF policy',service.replace('{ active policy-type','{ inactive policy-type'));
  add('transparent','WAF blocking disabled',service.replace('blocking-mode enabled','blocking-mode disabled'));
  add('draft','Draft WAF selection rule',service.replace('strategy /Common/first-match }','strategy /Common/first-match status draft }'));
  add('no-tls','Omit client SSL on port 443',service.replace(' /Common/clientssl { context clientside }',''));
  add('bad-tls','Attach client SSL on the wrong side',service.replace('context clientside','context serverside'));
  add('wrong-transport','Attach UDP to the TCP web listener',service.replace('profiles { /Common/tcp','profiles { /Common/udp'));
  add('different-host','Publish a different hostname',service);
  const last=rows.pop();
  rows.push(Object.freeze({...last,text:last.text.replace('wideip a /Common/shop.example.invalid','wideip a /Common/other.example.invalid')}));
 }
 return Object.freeze(rows);
}
