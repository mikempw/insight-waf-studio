// Fixed dependency diagrams describe only the declared example. Request
// decisions come from the strict worker and are never inferred from labels.
import {edgeExamples} from './rc91-edge-examples.mjs';
import {privateExamples} from './rc91-private-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={enforced:'Enforce on web',staged:'Stage on web',shared:'Enforce web + DNS'};
const names={
 standard:'Client exception first',order:'TCP drop first',disabled:'Disabled exception',broader:'Two-client subnet',
 'dns-only':'TCP port 53 only','web-only':'TCP port 443 only',range:'TCP ports 53–443','reverse-range':'Reversed port range',
 'no-filter':'Missing web firewall','bad-action':'Invalid action','no-guard':'Missing WAF policy',
 'no-security':'No web security','no-http':'No HTTP profile','no-tls':'No client TLS','wrong-side':'Wrong TLS context',
 'no-origin':'Missing origin pool','service-port':'Web on port 8443','no-service':'Missing east service',
 'no-dns-pool':'Missing DNS pool','no-monitor':'Missing monitor','udp-tcp':'TCP profile on UDP',
 'udp-port':'UDP on port 5353','no-dns-profile':'Missing DNS profile','udp-source':'Second UDP client',
 'udp-first':'UDP drop first','udp-staged':'Stage UDP only','udp-filter':'Missing UDP firewall',
 'tcp-filter':'Missing TCP firewall',host:'One host · /32',network:'Client subnet · /24',
 unaligned:'Host bits in subnet',invalid:'Invalid prefix · /33',any:'Every source · /0'
};
const cases=[...edgeExamples(),...privateExamples()];
const byText=new Map(cases.map(r=>[r.text,r]));
const byId=new Map(cases.map(r=>[r.id,r]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const guidance={
 host:'A /32 identifies one IPv4 source. Confirm that this is the source visible to the listener.',
 network:'The /24 includes both clients and every other address in the subnet. Confirm the intended access range.',
 unaligned:'The /24 source has host bits set. Check the network boundary or use /32 for one address.',
 invalid:'IPv4 prefixes stop at /32. Choose the intended source address and a valid mask.',
 any:'The 0.0.0.0/0 exception includes every IPv4 source. Narrow the rule before using it for restricted access.',
 order:'The TCP drop comes before the client exception. Check the order of the two rules.',
 disabled:'The TCP client exception is disabled. Review it before enabling access.',
 broader:'The TCP exception includes both clients. Use a single address to limit its scope.',
 'dns-only':'TCP port 53 excludes the web listener. Check where this restriction belongs.',
 'web-only':'TCP port 443 excludes DNS over TCP when the policy is shared.',
 range:'The exception includes every TCP port from 53 to 443. Narrow it if intermediate ports are unintended.',
 'reverse-range':'The range runs from 443 down to 53. Specify the lower bound first.',
 'no-filter':'The web listener references a missing firewall policy. Check the attachment against edge91_filter.',
 'bad-action':'Check the action spelling. The standard example uses accept, which does not request decisive acceptance.',
 'no-guard':'The WAF action references a missing policy. Check the reference to edge91_guard.',
 'no-security':'The web security profile is missing. Review the WAF prerequisites.',
 'no-http':'The HTTP profile is missing. Check the LTM policy requirements.',
 'no-tls':'Port 443 alone does not enable TLS. Restore the client SSL profile before relying on HTTPS.',
 'wrong-side':'The client SSL profile is attached on the server side. Review the profile context.',
 'no-origin':'The listener points to an undeclared origin pool. Check the reference to edge91_origin.',
 'service-port':'East monitors port 443, but the web listener uses 8443. Align the service and monitor.',
 'no-service':'The east pool member references an undeclared virtual service. Check the east server definition.',
 'no-dns-pool':'The Wide IP references a missing pool. Check the A pool edge91_pool.',
 'no-monitor':'The east service references a missing monitor. Check the reference to edge91_tcp.',
 'udp-tcp':'The UDP listener uses a TCP profile. Match the profile to the transport.',
 'udp-port':'The UDP listener uses 5353. Check where resolvers send queries and TCP retries.',
 'no-dns-profile':'The UDP listener references an undeclared DNS profile. Check edge91_query.',
 'udp-source':'The UDP exception uses the second address. Compare the same source over both DNS transports.',
 'udp-first':'The UDP drop precedes the exception. Check rule order before expecting a match.',
 'udp-staged':'The UDP policy is staged. Compare its matches separately from the enforced TCP rules.',
 'udp-filter':'The UDP listener references a missing firewall policy. Check edge91_filter.',
 'tcp-filter':'The DNS TCP listener references a missing firewall policy. Check edge91_filter.'
};
function listener(text,prefix,name){
 const line=text.split('\n').find(l=>l.startsWith('ltm virtual /Common/'+prefix+'_'+name+' '));
 const [,destination,port,protocol]=line.match(/ destination \/Common\/([\d.]+):(\d+) ip-protocol (\w+)/);
 const [,mode,policy]=line.match(/ fw-(enforced|staged)-policy \/Common\/(\w+)/)??[];
 const firewall=!policy?'No listener AFM policy':(mode==='staged'?'Staged AFM':'Enforced AFM')+' · '+policy;
 return Object.freeze({line,destination,port:Number(port),protocol,firewall});
}
export function edgeDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Choose an edge service and a modeled profile.');
 const internal=row.group.startsWith('private-'),prefix=internal?'orders91':'edge91';
 const web=listener(row.text,prefix,'vip'),udp=listener(row.text,prefix,'listener_udp'),tcp=listener(row.text,prefix,'listener_tcp');
 const clients=Object.freeze(internal?['10.71.6.8','10.71.6.9']:['192.0.2.8','192.0.2.9']);
 const request=Object.freeze({destination:web.destination,port:web.port,source:clients[0],hostname:prefix+'.example.invalid',uri:'/shop'});
 const advice=(guidance[id.slice(row.group.length+1)]??'').replaceAll('edge91',prefix);
 return Object.freeze({...row,base:modeledBaseline(profile),profile,web,tcp,udp,clients,request,advice,deploymentEnabled:false});
}
export function edgeForInputs(base,text,profile){
 const row=byText.get(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 return edgeDraft(row.id,profile);
}

function diagram(row){
 const section=el('section'),list=el('ul');
 section.className='siteDiagram';
 section.setAttribute('aria-label','Configured DNS, firewall and web dependencies');
 if(row.advice){
  const warning=el('p',row.advice);
  warning.className='siteWarning';
  section.append(warning);
 }else section.append(el('p','The firewall lists an exception for '+row.clients[0]+' before the drop rule. Compare it with '+row.clients[1]+'.'));
 function card(title,...values){
  const box=el('li');
  box.append(el('strong',title),...values.map(v=>el('span',v)));
  list.append(box);
 }
 const {text,web,tcp,udp}=row;
 const dns=entry=>{
  const [,transport,profile]=entry.line.match(/profiles \{ \/Common\/(\w+) \{ \} \/Common\/(\w+)/);
  return entry.protocol.toUpperCase()+' · '+entry.destination+':'+entry.port+' · '+transport+' + '+profile;
 };
 card('DNS listeners',dns(udp),udp.firewall,dns(tcp),tcp.firewall);
 const pool=text.match(/gtm wideip a .*? pools \{ \/Common\/(\w+)/)[1];
 const east=text.match(/_east_host:(\w+)/)[1];
 const [,address,monitor]=text.match(/_east_service \{ destination ([\d.:]+) monitor \/Common\/(\w+)/);
 const west=text.match(/_west_service \{ destination ([\d.:]+)/)[1];
 card('DNS publication',row.request.hostname+' → '+pool,
  'East · '+east+' · monitor '+monitor,'East service · '+address,'West service · '+west);
 const tls=web.line.match(/clientssl \{ context (\w+)/)?.[1]??'absent';
 const origin=web.line.match(/pool \/Common\/(\w+)/)[1];
 const guard=text.match(/asm enable policy \/Common\/(\w+)/)[1];
 const front=web.line.match(/policies \{ \/Common\/(\w+)/)[1];
 const backend=text.match(/members \{ \/Common\/\w+:(\d+) \{ address ([\d.]+)/);
 card('Web listener · '+web.destination+':'+web.port,web.firewall,
  'Client SSL · '+tls,'HTTP · '+(web.line.includes('/Common/http ')?'attached':'absent'));
 card('Web policies and origin','Web security · '+(web.line.includes('/Common/websecurity ')?'attached':'absent'),
  'LTM '+front+' → ASM '+guard,'Pool reference · '+origin,'Configured backend · '+backend[2]+':'+backend[1]);
 section.append(list,
  el('p','Staged rules show what would match. Only an enforced rule can stop the modeled path. The DNS resolver and web client can have different source addresses.'),
  el('p','AFM and GTM are absent from this modeled profile.'+(row.profile==='apm,ltm'?' ASM is also absent.':'')+
   ' Verify target provisioning. No DNS answer, TLS handshake, WAF enforcement or traffic delivery was tested.'));
 return section;
}
export function edgeReview(row){
 const box=el('details');
 box.id='vEdgeReview';box.open=true;
 box.append(el('summary','Configured DNS and web dependencies'),diagram(row));
 return box;
}
async function hash(value){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
export async function edgeComparison(base,text,profile){
 const row=edgeForInputs(base,text,profile),candidate=byId.get(row?.repair);
 if(!candidate||candidate.group!==row.group||candidate.text===text)return null;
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
 const advice=row.advice+' The alternative restores this example’s standard settings. Confirm intended access separately. It does not authorize a customer change.';
 return Object.freeze({advice,text:candidate.text,sha256,strict,eligible:false,deploymentEnabled:false,rollbackVerified:false});
}

export function mountEdgeBuilder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vEdge'+key;
  label.append(select);
  settings.append(label);
  return select;
 }
 const scope=field('Scope','Example network'),profile=field('Profile','Modeled profile');
 const group=field('Group','AFM attachment'),choice=field('Case','Configuration');
 scope.add(new Option('Example addresses','example'));
 scope.add(new Option('Private subnets','private'));
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,label] of Object.entries(groups))group.add(new Option(label,key));
 const preview=el('details'),code=el('pre'),map=el('div'),error=el('p'),guide=el('p');
 map.id='vEdgeMap';code.id='vEdgePreview';
 guide.setAttribute('role','status');
 preview.append(el('summary','Preview configuration'),code);
 const button=el('button','Verify edge service offline'),standard=el('button','Preview standard settings');
 button.type=standard.type='button';
 button.id='vEdgeGenerate';standard.id='vEdgeStandard';
 error.setAttribute('role','alert');
 root.replaceChildren(el('p','Follow the DNS and web listeners, then use Trace a request offline to compare two sources. Some examples contain deliberate errors.'),
  settings,guide,map,preview,button,standard,error);
 const current=()=>edgeDraft(choice.value,profile.value);
 function render(){
  const row=current();
  map.replaceChildren(diagram(row));
  code.textContent=row.text;
  standard.hidden=!row.repair;
  error.textContent=guide.textContent='';
 }
 function populate(){
  const previous=byId.get(choice.value);
  const variant=previous?previous.id.slice(previous.group.length+1):'standard';
  const family=(scope.value==='private'?'private-':'')+group.value;
  choice.replaceChildren();
  for(const row of cases)if(row.group===family)choice.add(new Option(names[row.id.slice(family.length+1)]??row.label,row.id));
  const expected=family+'-'+variant;
  choice.value=byId.has(expected)?expected:family+'-standard';
  render();
  if(choice.value!==expected)guide.textContent='No matching example for this group. The preview shows its standard settings.';
 }
 group.onchange=scope.onchange=()=>{pending();populate()};
 choice.onchange=profile.onchange=()=>{pending();render()};
 standard.onclick=()=>{
  const row=current();
  if(!row.repair)return;
  pending();choice.value=row.repair;render();
  guide.textContent='Standard settings are in the preview. Verify them separately to replace the editor contents.';
 };
 button.onclick=async()=>{
  if(button.disabled)return;
  const row=current();
  button.disabled=true;
  try{await apply(row.profile,row.base,row.text)}
  catch{error.textContent='Unable to verify these service settings. Check the draft and retry.'}
  finally{button.disabled=false}
 };
 populate();
}
