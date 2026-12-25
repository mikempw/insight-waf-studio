// Fixed file examples only. The ordinary merge review binds lab observations
// separately to the selected inventory and original declaration.
import {fireportsExamples} from './rc91-fireports-examples.mjs';
import {firefixExamples} from './rc91-firefix-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={
 enforced:'IPv4 HTTP',
 staged:'IPv6 HTTP',
 udp:'IPv4 UDP 53',
 waf:'IPv4 HTTPS and WAF'
};
const labels={
 exact:'Exact ports',
 'source-miss':'Different client port',
 'destination-miss':'Different service port',
 range:'Client and service ranges',
 'range-destination':'Service range only',
 'single-range':'Equal range endpoints',
 duplicate:'Duplicate service port',
 overlap:'Service port inside range',
 beyond:'Service range above 65535',
 wildcard:'Any service port spelling',
 'range-source':'Client range only',
 minimum:'Client port 1',
 maximum:'Client port 65535',
 'all-ports':'Client range 1–65535',
 'from-zero':'Client range from zero',
 'reverse-source':'Reversed client range',
 negative:'Negative client port',
 'no-source-port':'Omit the client port condition',
 'other-mode':'Exact ports',
 'other-mode-miss':'Different client port',
 'range-low':'Lower bounds',
 'range-high':'Upper bounds',
 'range-miss':'Different client range',
 multiple:'Several ports',
 reverse:'Reversed service range',
 overflow:'Client port above 65535',
 zero:'Service port zero',
 service:'Service name',
 'first-drop':'Drop rule first',
 linked:'Rules in a rule list',
 list:'Named service ports',
 'source-list':'Named client ports',
 'list-range':'Named service range',
 'list-block':'Empty block on list entry',
 'ref-block':'Empty block on reference',
 blocks:'Empty blocks on both',
 'linked-list':'Rule list and port list',
 'late-list':'Declare port list last',
 'missing-list':'Missing port list',
 'broken-reference':'Wrong list reference'
};
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
function choices(request){
 const sample=(id,label,fields)=>Object.freeze({id,label,request:Object.freeze({...request,...fields})});
 const {source_port,...withoutPort}=request;
 return Object.freeze([
  sample('start','Client port '+source_port),
  ...[49999,50001,50002,1,65535].map(source_port=>sample(String(source_port),'Client port '+source_port,{source_port})),
  Object.freeze({id:'unknown',label:'Client port omitted',request:Object.freeze(withoutPort)}),
  sample('other','Different client IP',{source:request.source.includes(':')?'2001:db8:5::9':'192.0.2.9'}),
  sample('listener','Different destination port · '+(request.port+1),{port:request.port+1})
 ]);
}
// Extract labels only from the local, fixed catalog, never from a user file.
const rows=[...fireportsExamples(),...firefixExamples()].map(({id,text})=>{
 const [group,...tail]=id.split('-'),key=tail.join('-');
 const listener=text.match(/destination \/Common\/([a-f:\d.]+)[.:](\d+) ip-protocol (tcp|udp) /);
 const filter=text.match(/source \{ addresses \{ (\S+) \}( (?:ports|port-lists) \{ [^{}]+(?:\{ \} )?\})? \} destination \{ ((?:ports|port-lists) \{ [^{}]+(?:\{ \} )?\}) \}/);
 if(!listener||!filter||!groups[group]||!labels[key])throw Error('Incomplete port example '+id);
 const [,destination,port,protocol]=listener;
 const request=Object.freeze({source:filter[1],source_port:50000,destination,port:Number(port),protocol,
  hostname:protocol==='tcp'?'shop.example.invalid':'',uri:protocol==='tcp'?'/shop/cart':''});
 const definition=text.match(/^security firewall port-list (.+)$/m)?.[1]??null;
 const samples=choices(request);
 const attachment=text.includes('fw-staged-policy ')?'Staged':'Enforced';
 const label=key.startsWith('other-mode')?attachment+' · '+labels[key]:labels[key];
 return Object.freeze({id,group,key,text,request,samples,label,definition,attachment,
  source:filter[2]?.trim()??null,target:filter[3],linked:text.includes('security firewall rule-list ')});
});
const byText=new Map(rows.map(row=>[row.text,row]));
const byId=new Map(rows.map(row=>[row.id,row]));
// Only pair fixed examples that differ solely by the attachment.
function otherAttachment(row){
 const field=row.attachment==='Staged'?'fw-enforced-policy':'fw-staged-policy';
 return byText.get(row.text.replace(/fw-(staged|enforced)-policy/,field));
}
export function fireportsForInputs(base,text,profile){
 const row=byText.get(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 return Object.freeze({...row,base,profile});
}
export function fireportsPair(text){
 const row=byText.get(text);
 if(!row)return null;
 const pair=fixes[row.key];
 if(!pair)return null;
 const [key,advice]=pair;
 const alternate=byId.get(row.group+'-'+key);
 return alternate&&alternate!==row?[advice,alternate.text]:null;
}
const listAdvice='The comparison uses literal ports. It will not follow shared list updates. Check the intended ports and revalidate the list on an AFM-provisioned target.';
const fixes={
 overflow:['exact','Replace the out-of-range client port. The example uses 50000. Confirm the intended client port before allowing it.'],
 zero:['exact','The comparison changes port zero to the listener port. Confirm this is the intended service.'],
 beyond:['exact','The upper bound exceeds 65535. The comparison narrows the service range to this listener port only. Check all intended ports.'],
 wildcard:['exact','The comparison replaces any with the exact listener port. Review the intended service scope before narrowing the rule.'],
 'from-zero':['exact','Choose a positive lower bound. The example restricts the client range to port 50000 only. Confirm which other ports should match.'],
 negative:['exact','The client port must be positive. This example uses 50000. Confirm which client port should match.'],
 list:['exact',listAdvice],
 'source-list':['exact',listAdvice],
 'list-range':['range-destination',listAdvice],
 'list-block':['exact',listAdvice],
 'ref-block':['exact',listAdvice],
 blocks:['exact',listAdvice],
 'linked-list':['linked',listAdvice],
 'late-list':['linked',listAdvice],
 'missing-list':['exact','Supply the missing list or correct the reference. '+listAdvice],
 'broken-reference':['exact','Check the list definition and reference name. '+listAdvice]
};

function guide(row){
 const {group,key,attachment}=row;
 const focus={
  'source-miss':'Compare client port 50000 with 50001.',
  'other-mode':'The attachment changes for the same service. Compare the exact ports example.',
  'other-mode-miss':'Try port 50000 then 50001 and compare the attachment with Different client port.',
  'range-source':'Compare client port 50001 with 50002.',
  'reverse-source':'The client range is reversed. Check the intended order and compare the Client range only example.',
  'no-source-port':'The rule omits client ports. Keep the client IP and try omitting the source port from the request.',
  minimum:'Compare client ports 1 and 50000.',
  maximum:'Compare client ports 65535 and 50000.',
  'from-zero':'The client port range starts at zero. Check both bounds before using it.',
  'all-ports':'Compare client ports 1 and 65535 with a missing client port.',
  negative:'Review the negative client port value.',
  beyond:'Check the service range. The upper bound exceeds 65535.',
  wildcard:'Review whether the service should match one port or a wider set.',
  'destination-miss':'The client connects to the listener port. The rule names a different port.',
  range:'Compare the upper bound 50001 with 50002.',
  'range-low':'Compare the lower bound 50000 with 49999.',
  'range-high':'Compare the upper bound 50000 with 50001.',
  'range-miss':'Compare client port 50000 with the lower bound 50001.',
  reverse:'The service range is reversed. Check the intended order and compare the Service range only example.',
  service:'Check the service name mapping on the target. A name alone cannot confirm delivery.',
  overflow:'The client port exceeds 65535. Confirm the intended value.',
  zero:'Port zero differs from this listener. Review the intended destination.',
  'first-drop':'The drop rule precedes the client rule. Check which rule matches first.',
  'missing-list':'The policy refers to a list absent from this example.',
  'broken-reference':'The list name in the rule differs from the declaration.'
 }[key]??'Compare client ports 50000 and 50001. Try omitting the client port as well.';
 const stage=attachment==='Staged'?'A staged match is a comparison only. It cannot stop this modeled request.':
  group==='waf'?'An enforced drop stops the trace before WAF selection. Selecting an ASM policy cannot establish its HTTP verdict.':
  group==='udp'?'This is a UDP listener on port 53. The trace cannot resolve a DNS query.':
  'An enforced drop stops this modeled request before the pool.';
 return focus+' '+stage;
}
function ruleMap(row){
 const section=el('section'),list=el('ul');
 section.className='siteDiagram';
 const {request:q}=row;
 function tile(title,value,note){
  const li=el('li');
  li.append(el('strong',title),el('b',value),el('span',note));
  list.append(li);
 }
 tile('Client',q.source+' · '+q.source_port,'Source · '+(row.source??'no port condition'));
 tile('Listener',q.destination+' · '+q.protocol.toUpperCase()+' '+q.port,'Destination · '+row.target);
 section.append(el('strong',row.attachment+' · '+(row.linked?'rule list':'inline policy')+' · client rule'),list);
 if(row.definition)section.append(el('p','Declared port list · '+row.definition));
 section.append(el('p',guide(row)));
 return section;
}
export function fireportsReview(row){
 const panel=ruleMap(row);
 panel.append(el('p','The two lab profiles do not list AFM. Verify provisioning, rule enforcement and traffic separately.'));
 return panel;
}
export function mountFireportsBuilder(root,{pending,apply}){
 const settings=el('div'),map=el('div'),preview=el('details'),source=el('pre'),error=el('p');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vFireports'+key;label.append(select);settings.append(label);
  return select;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Service'),choice=field('Case','Port rule');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,label] of Object.entries(groups))group.add(new Option(label,key));
 map.id='vFireportsMap';map.setAttribute('role','status');
 error.setAttribute('role','alert');
 preview.append(el('summary','Preview firewall policy and service'),source);
 source.id='vFireportsPreview';
 const compare=el('button'),button=el('button','Generate and verify offline');
 compare.id='vFireportsAttachment';compare.type='button';compare.className='secondary';
 button.id='vFireportsGenerate';button.type='button';
 root.replaceChildren(el('p','Compare the client port with the listener port, then trace a sample request. These profiles do not list AFM. No packets are sent.'),
  settings,map,preview,compare,button,error);
 function render(){
  const row=byId.get(choice.value);
  const alternate=otherAttachment(row);
  compare.hidden=!alternate;
  compare.textContent=alternate?'Preview '+alternate.attachment.toLowerCase()+' attachment':'';
  map.replaceChildren(ruleMap(row));
  source.textContent=row.text;error.textContent='';
 }
 function populate(key='exact'){
  const options=rows.filter(row=>row.group===group.value);
  const category=row=>row.key.startsWith('other-mode')?3:row.text.includes('port-lists ')?1:
   ['exact','source-miss','destination-miss','range','range-low','range-high','range-miss','multiple','first-drop','linked','range-destination','range-source','no-source-port'].includes(row.key)?0:2;
  choice.replaceChildren();
  for(const [index,title] of ['Exact ports and ranges','Named port lists','Boundary cases','Change attachment'].entries()){
   const section=el('optgroup');
   section.label=title;
   section.append(...options.filter(row=>category(row)===index).map(row=>new Option(row.label,row.id)));
   choice.append(section);
  }
  choice.value=group.value+'-'+key;
  render();
 }
 group.onchange=()=>{pending();populate(byId.get(choice.value).key)};
 profile.onchange=choice.onchange=()=>{pending();render()};
 compare.onclick=()=>{
  const alternate=otherAttachment(byId.get(choice.value));
  if(!alternate)return;
  pending();choice.value=alternate.id;render();choice.focus();
 };
 button.onclick=async()=>{
  if(button.disabled)return;
  const row=byId.get(choice.value);
  button.disabled=true;
  try{await apply(profile.value,modeledBaseline(profile.value),row.text)}
  catch{error.textContent='Could not verify this example. Reload and retry.'}
  finally{button.disabled=false}
 };
 populate();
}
