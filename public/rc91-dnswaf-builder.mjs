// The diagram is a view of a fixed merge. DNS membership and pool health,
// a listener's request policy, and a recorded MCPD verdict have separate scopes.
import {dnswafExamples} from './rc91-dnswaf-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={combined:'Path · one policy',separate:'Path · two policies',host:'Hostname · one policy'};
const examples=dnswafExamples();
const byId=new Map(examples.map(row=>[row.id,row]));
const byText=new Map(examples.map(row=>[row.text,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const shop='shop.example.invalid';
const warnings={
 'mismatch-address':'East points to a different address. Check the published address against the local listener.',
 'mismatch-port':'The east service uses port 8443. Confirm the monitor target. The web listener uses 443.',
 'west-first':'West has first preference. This merge includes no west web listener.',
 'east-only':'West is absent from the pool. The pool has no second site for failover.',
 monitorless:'Neither site has an explicit virtual server monitor. Confirm health detection separately.',
 'missing-dc':'Restore the missing east data center before referencing it from the server.',
 'missing-monitor':'Restore the missing site91_tcp monitor or review both service references.',
 'missing-server':'The pool references a missing east server. Restore the host and virtual server.',
 'missing-virtual':'The east server has no virtual server. Restore site91_east_service.',
 'wrong-member':'The east pool entry references the west virtual server. Check the host and service together.',
 'missing-pool':'The Wide IP references the missing A pool site91_pool. Restore the pool and members.',
 'query-missing':'The DNS listeners reference a missing profile. Restore site91_query.',
 'query-parent':'The DNS profile inherits from a missing parent. Check site91_unknown.',
 'query-tcp-udp':'The TCP listener has a UDP transport profile. Compare matching transports.',
 'query-udp-tcp':'The UDP listener has a TCP transport profile. Compare matching transports.',
 'query-duplicate':'Two TCP listeners share an endpoint. Check for overlap and missing UDP service.',
 'query-shift':'UDP is on 5353. Check how resolvers reach the expected DNS port.',
 'query-alternate':'UDP and TCP use different addresses. Confirm that both are reachable on retry.',
 'no-fallback':'No unconditional WAF action is defined. Check the action for unmatched requests.',
 'no-websecurity':'The web listener lacks websecurity. Check WAF processing requirements.',
 'no-http':'The policies require HTTP but the HTTP profile is missing.',
 'route-pool':'The forwarding action references a missing shop pool. Check the pool name.',
 'missing-guard':'The rule references a missing WAF policy. Compare the attached and declared names.',
 'missing-front':'The virtual server names an absent LTM policy. Check the listener attachment.',
 inactive:'The ASM policy is inactive. Verify activation before relying on protection.',
 transparent:'Blocking is disabled. Match the intended WAF mode before testing enforcement.',
 draft:'The LTM policy is a draft. Confirm publication and attachment.',
 'no-tls':'No client SSL profile is attached. Port 443 alone cannot establish TLS termination.',
 'bad-tls':'The client SSL profile has the wrong context. Check which side handles TLS.',
 'wrong-transport':'The TCP web listener has a UDP profile. Compare its transport settings.',
 'different-host':'The published domain differs from the shop request. Compare both hostnames on the same listener.'
};
function describe(row){
 const {text}=row;
 const domain=text.match(/^gtm wideip a \/Common\/(\S+)/m)[1];
 const pool=text.match(/^gtm pool a \/Common\/site91_pool .*$/m)?.[0]??'';
 const query=[...text.matchAll(/^ltm virtual \/Common\/site91_listener_\w+ \{ destination \/Common\/([\d.]+):(\d+) ip-protocol (\w+) profiles \{ \/Common\/(\w+) /gm)]
  .map(([,destination,port,protocol,transport])=>Object.freeze({destination,port:Number(port),protocol,transport}));
 const sites=[...pool.matchAll(/\/Common\/(site91_(east|west)_host):(\w+) \{ member-order (\d+) \}/g)]
  .map(([,host,side,service,order])=>{
   const line=text.split('\n').find(line=>line.startsWith('gtm server /Common/'+host+' '))??'';
   const dest=line.match(/ virtual-servers \{ (\w+) \{ destination ([\d.]+):(\d+)/);
   const endpoint=dest?.[1]===service?dest[2]+':'+dest[3]:null;
   return Object.freeze({side,service,order:Number(order),endpoint});
  }).sort((a,b)=>a.order-b.order);
 const listener=text.match(/^ltm virtual \/Common\/waf91_vip \{ destination \/Common\/([\d.]+):(\d+).*$/m);
 const tls=listener[0].includes('/Common/clientssl { context clientside }');
 const rule=text.match(/forward select pool \/Common\/(\w+)/)[1];
 const guard=text.match(/asm enable policy \/Common\/(\w+)/)[1];
 const request=Object.freeze({source:'192.0.2.8',protocol:'tcp',destination:listener[1],port:Number(listener[2]),
  hostname:shop,uri:'/shop/cart'});
 const samples=[];
 function sample(id,label,values){samples.push(Object.freeze({id,label,request:Object.freeze(values)}))}
 sample('shop','Shop · '+shop+'/shop/cart',request);
 sample('path','Other path · /other',{...request,uri:'/other'});
 sample('host','Other host · other.example.invalid',{...request,hostname:'other.example.invalid'});
 for(const protocol of ['udp','tcp']){
  const target=query.find(q=>q.protocol===protocol);
  if(target)sample(protocol,'DNS over '+protocol.toUpperCase()+' · '+target.destination+':'+target.port,
   {source:'192.0.2.53',protocol,destination:target.destination,port:target.port,hostname:'',uri:''});
 }
 return {request,samples:Object.freeze(samples),domain,query:Object.freeze(query),sites:Object.freeze(sites),tls,
  rule,guard,warning:warnings[row.key]??null};
}
export function dnswafDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Choose a DNS and WAF layout, example and modeled profile.');
 return Object.freeze({...row,...describe(row),profile,base:modeledBaseline(profile),deploymentEnabled:false});
}
export function dnswafForInputs(base,text,profile){
 const row=byText.get(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 return dnswafDraft(row.id,profile);
}
function diagram(row){
 const panel=el('section'),cards=el('ul');
 panel.className='siteDiagram';
 panel.setAttribute('aria-label','DNS, HTTPS and WAF dependencies');
 panel.append(el('strong',row.label));
 if(row.warning){
  const warning=el('p',row.warning);
  warning.className='siteWarning';panel.append(warning);
 }
 function card(title,lines){
  const li=el('li');
  li.append(el('strong',title),...lines.map(line=>el('span',line)));
  cards.append(li);
 }
 card('DNS query listeners',row.query.map(q=>q.protocol.toUpperCase()+' · '+q.destination+':'+q.port+' · '+q.transport+' profile'));
 card('Wide IP and A pool',[row.domain+' → site91_pool',...(row.sites.length?
  row.sites.map(site=>(site.side==='east'?'East':'West')+' · order '+site.order+' · '+(site.endpoint??'unresolved service')):
  ['A pool missing'])]);
 card('Local web listener',['waf91_vip · '+row.request.destination+':'+row.request.port,
  row.tls?'Client SSL · clientside':'Client TLS termination unconfirmed',
  row.group==='host'?'Host equals '+shop:'Path starts with /shop',
  row.group==='separate'?'Separate WAF and routing policies':'Combined WAF and routing policy']);
 card('Policy references',['Matching pool · '+row.rule,'Default pool · waf91_main',
  'ASM action · '+row.guard,row.text.includes('blocking-mode enabled')?'Blocking mode enabled':'Blocking mode disabled']);
 panel.append(cards,el('p','DNS queries use separate listeners. Only the east web service has a local example. The GTM service port is independent of the DNS address.'),
  el('p','GTM is absent from this modeled profile.'+(row.profile==='apm,ltm'?' ASM is also absent.':'')+
   ' No DNS response, site health, TLS handshake, WAF enforcement or traffic delivery was verified.'));
 return panel;
}
export function dnswafReview(row){
 const panel=el('details');panel.open=true;panel.id='vDnswafReview';
 panel.append(el('summary','DNS and web configuration'),diagram(row));return panel;
}

async function hash(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
export async function dnswafComparison(base,text,profile){
 const row=dnswafForInputs(base,text,profile);
 if(!row)return null;
 const {dnswafPair}=await import('./rc91-dnswaf-alternatives.mjs');
 const pair=dnswafPair(text);
 if(!pair||pair[0]!==text||pair[1]===text||byText.get(pair[1])?.group!==row.group||
    typeof pair[2]!=='string'||!pair[2].trim())return null;
 const {matrixLookup}=await import('./rc88-full-lookup.mjs');
 const [original,sha256]=await Promise.all([hash(text),hash(pair[1])]);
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
 return Object.freeze({text:pair[1],advice:pair[2],sha256,strict,eligible:false,rollbackVerified:false,deploymentEnabled:false});
}

export function mountDnswafBuilder(root,{pending,apply}){
 const controls=el('div'),map=el('div'),note=el('p'),error=el('p'),preview=el('details'),source=el('pre');
 controls.className='stackSettings';
 function field(name,title){
  const label=el('label',title),menu=el('select');
  menu.id='vDnswaf'+name;label.append(menu);controls.append(label);return menu;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Routing rule'),choice=field('Case','Service example');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,title] of Object.entries(groups))group.add(new Option(title,key));
 map.id='vDnswafMap';source.id='vDnswafPreview';
 preview.append(el('summary','Preview configuration'),source);
 note.setAttribute('role','status');error.setAttribute('role','alert');
 const verify=el('button','Verify service offline'),standard=el('button','Preview standard settings');
 verify.type=standard.type='button';verify.id='vDnswafGenerate';standard.id='vDnswafStandard';
 root.replaceChildren(el('p','Choose how the shop routes requests. After verification, open Trace a request offline to compare hostnames, paths and DNS transports. Your separate WAF policy draft stays unchanged.'),
  controls,map,preview,verify,standard,note,error);
 function draft(){return dnswafDraft(choice.value,profile.value)}
 function display(){
  const row=draft();
  source.textContent=row.text;
  map.replaceChildren(diagram(row));
  standard.hidden=row.key==='standard';
  note.textContent=error.textContent='';
 }
 const sections={standard:'Publication and sites','query-missing':'DNS listeners','no-fallback':'Web routing and WAF'};
 function populate(){
  const previous=byId.get(choice.value)?.key??'standard';
  let section;
  choice.replaceChildren();
  for(const row of examples.filter(r=>r.group===group.value)){
   if(sections[row.key]){
    section=el('optgroup');section.label=sections[row.key];choice.append(section);
   }
   section.append(new Option(row.label,row.id));
  }
  choice.value=group.value+'-'+previous;display();
 }
 group.onchange=()=>{pending();populate()};
 profile.onchange=choice.onchange=()=>{pending();display()};
 standard.onclick=()=>{
  pending();choice.value=group.value+'-standard';display();
  note.textContent='Only the preview changed. Verify the standard example separately to replace the draft.';
 };
 verify.onclick=async()=>{
  if(verify.disabled)return;
  const row=draft();verify.disabled=true;
  try{await apply(row.profile,row.base,row.text)}
  catch{error.textContent='Unable to verify this example. Check the draft and try again.'}
  finally{verify.disabled=false}
 };
 populate();
}
