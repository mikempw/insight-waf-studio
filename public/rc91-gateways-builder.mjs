// The diagram reads declarations from fixed examples. Only the offline worker
// compares routes to the actual members of a selected virtual server.
import {gatewaysExamples} from './rc91-gateways-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={http:'HTTP · 80',https:'HTTPS · 443'};
const examples=gatewaysExamples();
const byId=new Map(examples.map(row=>[row.id,row]));
const byText=new Map(examples.map(row=>[row.text,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const warnings={
 connected:'Both members share the inside self IP network. Check their connected paths.',
 mixed:'Only member A shares the inside self IP network. Compare the route to member B.',
 'no-route':'The export contains no static route to these members. Check the full routing inventory.',
 lower:'Only member A falls inside the declared /25. Check the route to member B.',
 upper:'Only member B falls inside the declared /25. Check the route to member A.',
 split:'The two halves of the network use different gateways. Trace each member separately.',
 specific:'Member B also matches a more specific /25. Compare the two next hops.',
 'specific-front':'The more specific route for member B points toward the client VLAN. Check the intended path.',
 tie:'Two routes declare the same network. Resolve the overlap before relying on a next hop.',
 front:'The next hop is on the client network. Confirm the intended egress VLAN and return path.',
 self:'The next hop equals the inside self IP. Check the address of the intended router.',
 outside:'The gateway is outside both declared self IP networks. Check how to reach it.',
 recursive:'The gateway falls inside the network it routes. Check for a directly reachable router.',
 network:'The gateway is the subnet address. Configuration acceptance cannot establish a usable next hop. Check the intended router address.',
 broadcast:'The gateway is the subnet broadcast address. Configuration acceptance cannot establish a usable next hop. Check the intended router address.',
 'host-bits':'The route has host bits set. Compare the intended network and mask.',
 'direct-route':'The static route overlaps the client network. Check coverage of the backend network.',
 'back-missing':'No inside self IP is declared. Verify the network export and Automap options.',
 'back-mask':'The gateway is outside the declared server subnet. Check the self IP mask.',
 'back-client':'Both self IPs reference the outside VLAN. Confirm the intended server VLAN.',
 'back-vlan':'The server self IP references an absent VLAN. Check its attachment.',
 'vlan-missing':'The inside VLAN is missing. Check the dependency of the server self IP.',
 tag:'Both VLANs use the same tag. Check the intended segmentation.',
 ingress:'The listener accepts the inside VLAN only. Compare the same client on each VLAN.',
 excluded:'The listener excludes the outside VLAN. Compare the same client on each VLAN.',
 'vip-vlan':'The listener references a missing VLAN. Check the ingress restriction.',
 source:'The listener source has host bits set. Check the intended client network.',
 none:'Listener SNAT is disabled. Check standalone SNAT rules and the backend route to the client through BIG-IP.',
 implicit:'No listener SNAT setting is declared. Check source preservation and return routing.',
 snat:'The SNAT type has no translation pool. Verify the intended translation configuration.',
 'wrong-transport':'The TCP listener has a UDP profile. Check the transport before reviewing routes.',
 pool:'The listener references a missing pool. Compare the declared pool name.',
 monitor:'The pool monitor is missing. Check health separately from route selection.',
 duplicate:'The nodes share an address. Confirm the intended backend identities.',
 'no-http':'No HTTP profile is attached. An open service port cannot establish HTTP processing.'
};
function describe({text,key}){
 const line=text.split('\n').find(l=>l.startsWith('ltm virtual '));
 const [,destination,port,source,pool]=line.match(/destination \/Common\/([\d.]+):(\d+) source (\S+) ip-protocol tcp pool \/Common\/(\w+)/);
 const [,vlan,mode]=line.match(/vlans \{ \/Common\/(\w+) \} vlans-(enabled|disabled)/);
 const snat=line.match(/source-address-translation \{ type (\w+) /)?.[1]??'omitted';
 const collect=re=>Object.freeze([...text.matchAll(re)].map(m=>Object.freeze(m.slice(1))));
 const vlans=collect(/^net vlan \/Common\/(\w+) \{ tag (\d+)/gm);
 const self=collect(/^net self \/Common\/(\w+) \{ address (\S+) vlan \/Common\/(\w+)/gm);
 const routes=collect(/^net route \/Common\/(\w+) \{ network (\S+) gw (\S+)/gm);
 const members=collect(/\/Common\/(gw91_[ab]):8080 \{ address ([\d.]+)/g);
 const http=line.includes('/Common/http {');
 const request=Object.freeze({source:'192.0.2.9',destination,port:Number(port),protocol:'tcp',
  vlan:'/Common/gw91_outside',hostname:http?'shop.example.invalid':'',uri:http?'/shop':''});
 const samples=[Object.freeze({id:'outside',label:'Client on outside VLAN',request})];
 if(vlans.some(([name])=>name==='gw91_inside'))samples.push(Object.freeze({id:'inside',label:'Same client on inside VLAN',
  request:Object.freeze({...request,vlan:'/Common/gw91_inside'})}));
 return {request,samples:Object.freeze(samples),source,pool,vlan,mode,snat,vlans,self,routes,members,http,warning:warnings[key]??null};
}
export function gatewayDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Choose a web protocol, example and modeled profile.');
 return Object.freeze({...row,...describe(row),profile,base:modeledBaseline(profile),deploymentEnabled:false});
}
export function gatewayForInputs(base,text,profile){
 const row=byText.get(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 return gatewayDraft(row.id,profile);
}
function diagram(row){
 const panel=el('section'),cards=el('ul'),q=row.request;
 panel.className='siteDiagram';panel.setAttribute('aria-label','Listener, network and pool dependencies');
 panel.append(el('strong',row.label));
 if(row.warning){
  const warning=el('p',row.warning);
  warning.className='siteWarning';panel.append(warning);
 }
 function card(title,...lines){
  const li=el('li');
  li.append(el('strong',title),...lines.map(line=>el('span',line)));
  cards.append(li);
 }
 card('Client → listener',row.source+' → '+q.destination+':'+q.port,(row.mode==='enabled'?'Allow only ':'Exclude ')+row.vlan,
  'Pool · '+row.pool,'Listener SNAT · '+row.snat);
 card('VLANs and self IPs','Self IPs · allow-service none',...row.vlans.map(([name,tag])=>name+' · tag '+tag),
  ...row.self.map(([name,ip,vlan])=>name+' · '+ip+' on '+vlan));
 card('Static routes',...(row.routes.length?row.routes.map(([name,network,gw])=>name+' · '+network+' → '+gw):['None in this merge']));
 card('Pool · gw91_origin',...row.members.map(([name,ip])=>name+' · '+ip+':8080'));
 panel.append(cards,el('p',row.snat==='automap'?'Automap depends on eligible self IPs and the route back to them. No address is selected here.':
  'Check translation and the return path separately.'),
  el('p','The example VLANs have no interface bindings. An offline pass covers modeled configuration and rollback only. Backend connectivity remains untested.'));
 return panel;
}
export function gatewayReview(row){
 const panel=el('details');panel.open=true;panel.id='vGatewayReview';
 panel.append(el('summary','Listener and network configuration'),diagram(row));return panel;
}

async function hash(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
export async function gatewayComparison(base,text,profile){
 const row=gatewayForInputs(base,text,profile);
 if(!row)return null;
 const {gatewaysPair}=await import('./rc91-gateways-alternatives.mjs');
 const pair=gatewaysPair(text);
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

export function mountGatewayBuilder(root,{pending,apply}){
 const controls=el('div'),map=el('div'),note=el('p'),error=el('p'),preview=el('details'),source=el('pre');
 controls.className='stackSettings';
 function field(name,title){
  const label=el('label',title),menu=el('select');
  menu.id='vGateway'+name;label.append(menu);controls.append(label);return menu;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Web listener'),choice=field('Case','Service example');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,title] of Object.entries(groups))group.add(new Option(title,key));
 map.id='vGatewayMap';source.id='vGatewayPreview';
 preview.append(el('summary','Preview configuration'),source);
 note.setAttribute('role','status');error.setAttribute('role','alert');
 const verify=el('button','Verify service offline'),standard=el('button','Preview standard settings');
 verify.type=standard.type='button';verify.id='vGatewayGenerate';standard.id='vGatewayStandard';
 root.replaceChildren(el('p','Choose a network layout. After verification, open Trace a request offline to compare ingress VLANs and inspect the route to each member.'),
  controls,map,preview,verify,standard,note,error);
 function draft(){return gatewayDraft(choice.value,profile.value)}
 function display(){
  const row=draft();
  source.textContent=row.text;
  map.replaceChildren(diagram(row));
  standard.hidden=row.key==='standard';
  note.textContent=error.textContent='';
 }
 const sections={standard:'Routes to members',tie:'Gateway and subnet checks','back-missing':'Self IPs and VLANs',ingress:'Listener restrictions',none:'Translation and application'};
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
