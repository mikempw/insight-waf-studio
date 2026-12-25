// Only exact, predeclared examples have a diagram. No Tcl evaluation.
import {iroutesExamples} from './rc91-iroutes-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={path:'HTTP path prefix',host:'HTTP hostname',request:'Every HTTP request',client:'Every accepted connection'};
const examples=iroutesExamples();
const byId=new Map(examples.map(row=>[row.id,row]));
const byText=new Map(examples.map(row=>[row.text,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const warnings={
 https:'HTTP routing assumes successful TLS termination. Check the client SSL profile and certificate.',
 'client-http':'HTTP is explicitly client-side. Check how the service processes server responses.',
 'server-http':'HTTP is explicitly server-side. Confirm that client HTTP events will be available.',
 'explicit-http':'HTTP is explicitly attached to both sides. Check that both sides use HTTP.',
 'no-http':'The listener has no HTTP profile. Check the event requirement before using HTTP conditions.',
 'tls-no-http':'Client SSL alone does not provide HTTP parsing. Review the event requirement.',
 'bad-tls':'Client SSL is attached on the server side. Compare client-side termination.',
 udp:'UDP has no HTTP profile here. Confirm the event and backend transport separately.',
 'udp-http':'An HTTP attachment alone cannot establish HTTP delivery over UDP.',
 'wrong-transport':'The UDP profile conflicts with the TCP listener. Compare matching transports.',
 fast:'FastL4 event behavior is unresolved. Verify that the service can trigger this rule.',
 'fast-http':'Routing with FastL4 and HTTP is unresolved. Configuration acceptance cannot establish HTTP processing or event behavior.',
 'no-default':'No default pool is configured. Check the path for requests that do not select a pool.',
 'same-pool':'The iRule and listener reference the same pool. Confirm the intended route.',
 'missing-default':'The listener default pool is absent. Restore the pool or correct the reference.',
 'missing-pool':'The rule names an absent pool. Correct the pool reference before testing traffic.',
 'missing-rule':'The attached iRule is absent. Check that the attachment names the declared rule.',
 'detached-tcp':'The rule is detached. This TCP listener has no HTTP profile.',
 duplicate:'The same iRule is attached twice. Event behavior is unresolved. Compare a single attachment before testing traffic.',
 detached:'The rule is declared without an attachment. The listener cannot use it.',
 'detached-pool':'The detached rule references a missing pool. Check that dependency before any attachment.',
 member:'The shop member address differs from its node. Compare the node and member addresses.',
 monitor:'The shop pool references a missing monitor. Correct the reference and verify health separately.'
};
function describe({group,key,text}){
 const listener=text.split('\n').find(line=>line.startsWith('ltm virtual '));
 const [,destination,port,protocol]=listener.match(/destination \/Common\/([\d.]+):(\d+) ip-protocol (tcp|udp)/);
 const http=listener.match(/\/Common\/http \{ (?:context (\w+) )?\}/);
 const ssl=listener.match(/\/Common\/clientssl \{ context (\w+)/)?.[1];
 const transport=listener.match(/profiles \{ \/Common\/(\w+) /)[1];
 const fallback=listener.match(/ pool \/Common\/(\w+)/)?.[1];
 const bindings=listener.match(/rules \{ (.*?) \}/)?.[1].replaceAll('/Common/','')??'Detached';
 const action=text.match(/when [^\n]*pool \/Common\/(\w+)/)[1];
 const event=group==='client'?'CLIENT_ACCEPTED':'HTTP_REQUEST';
 const test=group==='host'?'Host equals shop.example.invalid':group==='path'?'Path starts with /shop':'Unconditional';
 const web=protocol==='tcp'&&Boolean(http);
 const request=Object.freeze({source:'192.0.2.8',destination,protocol,port:Number(port),
  hostname:web?'shop.example.invalid':'',uri:web?'/shop/cart':''});
 const samples=[Object.freeze({id:'shop',label:web?'Shop · shop.example.invalid/shop/cart':protocol.toUpperCase()+' connection',request})];
 if(web)samples.push(
  Object.freeze({id:'path',label:'Other path · /other',request:Object.freeze({...request,uri:'/other'})}),
  Object.freeze({id:'host',label:'Other host · other.example.invalid',request:Object.freeze({...request,hostname:'other.example.invalid'})}));
 return {request,samples:Object.freeze(samples),http:http?(http[1]??'default context'):null,ssl,transport,fallback,
  bindings,action,event,test,warning:warnings[key]??null};
}
export function irouteDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Choose a routing condition, example and modeled profile.');
 return Object.freeze({...row,...describe(row),profile,base:modeledBaseline(profile),deploymentEnabled:false});
}
export function irouteForInputs(base,text,profile){
 const row=byText.get(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 return irouteDraft(row.id,profile);
}
function diagram(row){
 const panel=el('section'),cards=el('ul'),q=row.request;
 panel.className='siteDiagram';panel.setAttribute('aria-label','Listener and iRule dependencies');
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
 card('Listener · ir91_vip',q.protocol.toUpperCase()+' · '+q.destination+':'+q.port,
  'Transport profile · '+row.transport,'HTTP · '+(row.http??'Absent'),'Client SSL · '+(row.ssl??'Absent'));
 card('Declared rule · ir91_choose',row.event,row.test,'Attachment · '+row.bindings);
 card('Pool references','Rule action · '+row.action,'Listener default · '+(row.fallback??'None'));
 card('Pool members','ir91_main · 192.0.2.81:8080','ir91_shop · '+(row.key==='member'?'192.0.2.83:8080 · node 192.0.2.82':'192.0.2.82:8080'));
 panel.append(cards,el('p','Static references only. Studio does not compile or execute Tcl. Configuration validation cannot prove event behavior, backend health or traffic delivery.'));
 return panel;
}
export function irouteReview(row){
 const panel=el('details');panel.open=true;panel.id='vIrouteReview';
 panel.append(el('summary','iRule and pool configuration'),diagram(row));return panel;
}

async function hash(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
export async function irouteComparison(base,text,profile){
 const row=irouteForInputs(base,text,profile);
 if(!row)return null;
 const {iroutesPair}=await import('./rc91-iroutes-alternatives.mjs');
 const pair=iroutesPair(text);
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

export function mountIrouteBuilder(root,{pending,apply}){
 const controls=el('div'),map=el('div'),note=el('p'),error=el('p'),preview=el('details'),source=el('pre');
 controls.className='stackSettings';
 function field(name,title){
  const label=el('label',title),menu=el('select');
  menu.id='vIroute'+name;label.append(menu);controls.append(label);return menu;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Rule trigger'),choice=field('Case','Service example');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,title] of Object.entries(groups))group.add(new Option(title,key));
 map.id='vIrouteMap';source.id='vIroutePreview';
 preview.append(el('summary','Preview configuration'),source);
 note.setAttribute('role','status');error.setAttribute('role','alert');
 const verify=el('button','Verify service offline'),standard=el('button','Preview standard settings');
 verify.type=standard.type='button';verify.id='vIrouteGenerate';standard.id='vIrouteStandard';
 root.replaceChildren(el('p','Choose when the rule should send traffic to a pool. After checking the configuration, open Trace a request offline to compare a different path or hostname on HTTP examples.'),
  controls,map,preview,verify,standard,note,error);
 function draft(){return irouteDraft(choice.value,profile.value)}
 function display(){
  const row=draft();
  source.textContent=row.text;
  map.replaceChildren(diagram(row));
  standard.hidden=row.key==='standard';
  note.textContent=error.textContent='';
 }
 const sections={standard:'HTTP and client SSL',udp:'Transport profiles','no-default':'Pool and rule references'};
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
