// A diagram of fixed declarations only. It does not predict a DNS answer,
// probe a site, or give a customer draft a lab example's recorded result.
import {sitesExamples} from './rc91-sites-examples.mjs';
import {queriesExamples} from './rc91-queries-examples.mjs';
import {failoverExamples} from './rc91-failover-examples.mjs';
import {failoverRequest,historicalSites} from './rc91-failover-builder.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={dns:'DNS only',ltm:'DNS + HTTPS',waf:'DNS + HTTPS + WAF'};
const examples=[...sitesExamples(),...queriesExamples(),...failoverExamples()];
const byText=new Map(examples.map(row=>[row.text,row]));
const byId=new Map(examples.map(row=>[row.id,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});

export function sitesForText(text){
 return byText.get(text)??null;
}
export function sitesDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Choose a DNS service and a modeled profile.');
 const local=row.text.match(/^ltm virtual \/Common\/site91_vip \{ destination \/Common\/([\d.]+):(\d+) /m);
 const request=local?Object.freeze({destination:local[1],port:Number(local[2]),hostname:'site91.example.invalid',uri:'/'}):null;
 if(row.id.includes('-failover-'))return Object.freeze({...row,base:modeledBaseline(profile),profile,
  request:failoverRequest,https:request,failover:true,deploymentEnabled:false});
 return Object.freeze({...row,base:modeledBaseline(profile),profile,request,deploymentEnabled:false});
}
export function sitesForInputs(base,text,profile){
 const row=sitesForText(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 return sitesDraft(row.id,profile);
}

const checks={
 'unknown-dc':'The prober references an undeclared data center. Confirm its location.',
 'empty-prober':'Supply the local prober address. A declaration alone cannot determine site health.',
 'no-prober':'No local prober. Verify health detection and check how the longer TTL influences clients.',
 'bad-probe':'The west virtual server references a missing monitor. Restore the TCP monitor reference.',
 'missing-profile':'Both query listeners reference a missing DNS profile. Restore site91_query with the built-in DNS parent.',
 legacy:'Use member-order for pool members. The Wide IP pool reference uses order instead.',
 negative:'Use distinct, nonnegative member-order values.',
 sparse:'There is a gap in member order. Compare consecutive order values.',
 'missing-dc':'The east server references a missing data center. Declare site91_east.',
 'missing-monitor':'Both virtual servers reference the missing TCP monitor site91_tcp. Restore it or change both references.',
 'missing-server':'The east server is missing. Restore site91_east_host and its virtual server.',
 'missing-virtual':'The east host has no site91_east_service. Restore that virtual server.',
 'wrong-member':'The pool references the west virtual server on the east host. Use site91_east_service there.',
 'missing-pool':'The Wide IP references a missing pool. Declare the A pool site91_pool.',
 'duplicate-member':'The east member is repeated. The west site cannot provide failover through this pool.',
 'duplicate-order':'Both members have order 0. Give each member a distinct order before relying on a preference.',
 'east-only':'The west server is defined but absent from the pool. No west failover is configured.',
 monitorless:'Neither virtual server has an explicit monitor. Verify health detection before relying on failover.'
};
const queryChecks={
 udp:'UDP only. This example has no listener for clients that need TCP.',
 tcp:'TCP only. This example has no listener for UDP queries.',
 missing:'Missing DNS profile site91_query. Declare it or use the built-in DNS profile.',
 parent:'Missing DNS parent site91_unknown. Verify the parent of site91_query.',
 'tcp-udp':'Transport mismatch. The TCP listener references a UDP profile.',
 'udp-tcp':'Transport mismatch. The UDP listener references a TCP profile.',
 duplicate:'Duplicate TCP endpoint. Remove or readdress one listener and check whether UDP is needed.',
 shift:'The UDP port is 5353. Check whether clients can reach both transports on the intended DNS port.',
 alternate:'The UDP and TCP addresses differ. Check both destinations if clients retry a query over TCP.'
};
function queries(row){
 const box=el('div');
 box.className='siteQueries';
 box.append(el('strong','DNS query listeners'));
 const matches=row.text.matchAll(/^ltm virtual \/Common\/site91_listener_\w+ \{ destination \/Common\/([\d.:]+) ip-protocol (\w+) profiles \{ \/Common\/(\w+) \{ \} \/Common\/(\w+) /gm);
 for(const [,destination,protocol,transport,dns] of matches)
  box.append(el('span',protocol.toUpperCase()+' · '+destination+' · profiles '+transport+' + '+dns));
 const parent=row.text.match(/^ltm profile dns \/Common\/site91_query \{ defaults-from \/Common\/(\w+) /m);
 if(parent)box.append(el('span','site91_query → '+parent[1]));
 const warning=queryChecks[row.id.split('-query-')[1]];
 if(warning){
  const alert=el('span',warning);
  alert.className='siteWarning';
  box.append(alert);
 }
 box.append(el('span','Query destinations are separate from the addresses published by the Wide IP.'));
 return box;
}
function properties(row){
 const lines=row.text.trimEnd().split('\n');
 const find=prefix=>lines.find(line=>line.startsWith(prefix));
 const pool=find('gtm pool a /Common/site91_pool ');
 const members=[...(pool??'').matchAll(/\/Common\/(\w+_host):(\w+_service) \{ (?:member-)?order (-?\d+) \}/g)];
 const endpoints=members.map(([,host,service,order])=>{
  const server=find('gtm server /Common/'+host+' ');
  const center=server?.match(/ datacenter \/Common\/(\w+)/)?.[1];
  const virtual=server?.match(/ virtual-servers \{ (\w+) \{ destination ([\d.]+):(\d+)(?: monitor \/Common\/(\w+))?/);
  const valid=virtual?.[1]===service;
  const monitor=valid&&virtual[4];
  return {host,service,order,center,ip:valid?virtual[2]:null,port:valid?Number(virtual[3]):null,monitor,
   issue:!server?'Missing server':!valid?'Missing virtual server':
    !find('gtm datacenter /Common/'+center+' ')?'Missing data center':
    !monitor?'No explicit monitor':!find('gtm monitor tcp /Common/'+monitor+' ')?'Missing monitor':null};
 });
 const mode=pool?.match(/ load-balancing-mode ([\w-]+)/)?.[1];
 const east=endpoints.find(endpoint=>endpoint.host==='site91_east_host');
 const key=row.id.slice(row.group.length+1).replace(/^failover-/,'');
 const local=row.failover?row.https:row.request;
 const warning=checks[key]??(east?.ip&&local&&east.ip!==local.destination?
  'Address mismatch. The east destination differs from the local HTTPS listener. Check both addresses.':
  east?.port&&local&&east.port!==local.port?
  'Port mismatch. The east service specifies '+east.port+' while the local listener uses '+local.port+'. Check which service the monitor tests.':'');
 return {mode,endpoints,warning,local,ttl:pool?.match(/ ttl (\d+) /)?.[1],prober:find('gtm server /Common/site91_prober ')};
}
function map(row){
 const {mode,endpoints,warning,prober,ttl,local:listener}=properties(row);
 const panel=el('section');
 panel.className='siteDiagram';
 panel.setAttribute('aria-label','Configured DNS dependencies');
 if(row.id.includes('-query-')||row.failover)panel.append(queries(row));
 if(row.failover)panel.append(el('p','After verifying, open Trace a request offline to compare site outages and recovery over UDP and TCP.'));
 const summary=el('strong','Wide IP · site91.example.invalid → A pool · site91_pool');
 panel.append(summary);
 if(warning){
  const alert=el('p',warning);
  alert.className='siteWarning';
  panel.append(alert);
 }
 if(mode){
  panel.append(el('p',mode+' · TTL '+ttl+' seconds · alternate and fallback modes disabled'));
  const sites=el('ul');
  for(const {host,service,order,center,ip,port,monitor,issue} of endpoints){
   const card=el('li');
   card.append(el('strong',host+' · order '+order),el('span',service));
   if(center)card.append(el('span','Data center · '+center));
   if(ip)card.append(el('b',ip+':'+port));
   if(monitor)card.append(el('span','Monitor · '+monitor));
   if(issue){
    card.append(el('strong',issue));
    card.className='siteWarning';
   }
   sites.append(card);
  }
  panel.append(sites);
 }
 if(prober)panel.append(el('p',prober.includes('198.51.100.110')?'BIG-IP prober declared at 198.51.100.110. Probe activity is unknown.':'BIG-IP prober has no configured address.'));
 if(listener){
  const local=el('div');
  local.append(el('strong','Local HTTPS · site91_vip · '+listener.destination+':'+listener.port),
   el('span','site91_origin → site91_node · 192.0.2.111:8080'));
  if(row.group==='waf')local.append(el('span','LTM policy site91_front → ASM policy site91_guard'));
  panel.append(local,el('p','The local listener is declared separately. Its address and port cannot establish a live DNS-to-HTTPS path.'));
 }else panel.append(el('p','There is no local HTTPS listener in this declaration.'));
 panel.append(el('p','DNS A records carry addresses only. Ports above describe services. DNS answers, site health, failover, traffic and WAF enforcement remain untested.'));
 panel.append(el('p','GTM is absent from this modeled profile.'+(row.group==='waf'&&row.profile==='apm,ltm'?' ASM is also absent.':'')+' Check target provisioning and verify recovery separately.'));
 return panel;
}
export function sitesReview(row){
 const details=el('details');
 details.id='vSitesReview';
 details.open=true;
 details.append(el('summary','Configured DNS dependencies'),map(row));
 return details;
}

async function hash(value){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
export async function sitesComparison(base,text,profile){
 const row=sitesForInputs(base,text,profile);
 if(!row)return null;
 const query=row.id.includes('-query-');
 const missingProfile=row.id.endsWith('-failover-missing-profile');
 const candidate=byId.get(row.group+(missingProfile?'-failover-derived':row.failover?'-failover-standard':query?'-query-both':'-standard'));
 if(!candidate||candidate.text===text)return null;
 const {matrixLookup}=await import('./rc88-full-lookup.mjs');
 const [original,sha256]=await Promise.all([hash(text),hash(candidate.text)]);
 let strict;
 for(const modules of profiles){
  const scope={modules,version:'17.5.1.6',build:'0.0.25',baselineSha256:await hash(modeledBaseline(modules))};
  const prior=matrixLookup({...scope,proposalSha256:original});
  const alternative=matrixLookup({...scope,proposalSha256:sha256});
  if(!prior?.exact||!alternative?.exact||prior.template||alternative.template||prior.eligible||alternative.eligible||
    !['INPUT_REJECTED','SYNTAX_REJECTED','MCPD_REJECTED'].includes(prior.native)||
    alternative.native!=='ACCEPTED'||!['PASS','REVIEW'].includes(alternative.strict))return null;
  if(modules===profile)strict=alternative.strict;
 }
 const issue=query?queryChecks[row.id.split('-query-')[1]]:properties(row).warning;
 const advice=[issue,missingProfile?'This comparison adds the profile definition and leaves both listener references intact.':
  row.failover?'Compare the east-first service with both DNS listeners, a local prober and one shared TCP monitor. Confirm the prober address and both service endpoints before adapting this example.':
  query?'Compare TCP and UDP on 203.0.113.53 port 53 with matching transport profiles.':
  'Compare the two-site example with east first, a shared TCP monitor and distinct members.'].filter(Boolean).join(' ');
 return Object.freeze({advice,text:candidate.text,sha256,strict,eligible:false,deploymentEnabled:false,rollbackVerified:false});
}

export function mountSitesBuilder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vSites'+key;
  label.append(select);
  settings.append(label);
  return select;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Service'),mode=field('Mode','Compare'),choice=field('Case','DNS configuration');
 mode.add(new Option('Publication and listeners','configuration'));
 mode.add(new Option('Site failover over UDP and TCP','failover'));
 const history=historicalSites();
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,label] of Object.entries(groups))group.add(new Option(label,key));
 const preview=el('details'),code=el('pre'),diagram=el('div'),error=el('p');
 diagram.id='vSitesMap';
 code.id='vSitesPreview';
 preview.append(el('summary','Preview configuration'),code);
 const button=el('button','Verify DNS offline');
 button.type='button';
 button.id='vSitesGenerate';
 error.setAttribute('role','alert');
 root.replaceChildren(el('p','Compare two sites and inspect their configured dependencies before checking the draft offline. Some examples contain deliberate errors.'),
  settings,diagram,preview,history,button,error);
 const current=()=>sitesDraft(choice.value,profile.value);
 function render(){
  const row=current();
  diagram.replaceChildren(map(row));
  code.textContent=row.text;
  error.textContent='';
 }
 function populate(){
  const failover=mode.value==='failover';
  history.hidden=!failover;
  const variant=choice.value.split('-').slice(1).join('-');
  choice.replaceChildren();
  for(const query of failover?[false]:[false,true]){
   const section=el('optgroup');
   section.label=failover?'Site failover':query?'DNS query listeners':'Site publishing';
   for(const row of examples)
    if(row.group===group.value&&row.id.includes('-failover-')===failover&&row.id.includes('-query-')===query)section.append(new Option(row.label,row.id));
   choice.append(section);
  }
  choice.value=group.value+'-'+(variant&&variant.startsWith('failover-')===failover?variant:failover?'failover-standard':'standard');
  render();
 }
 group.onchange=mode.onchange=()=>{pending();populate()};
 choice.onchange=profile.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const row=current();
  button.disabled=true;
  try{await apply(row.profile,row.base,row.text)}
  catch{error.textContent='Unable to check this DNS example. Review the draft and retry.'}
  finally{button.disabled=false}
 };
 populate();
}
