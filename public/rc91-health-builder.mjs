// Fixed example descriptions show configuration intent. The strict worker
// computes monitor thresholds and hypothetical member eligibility separately.
import {healthExamples} from './rc91-health-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={builtin:'Built-in checks',custom:'Custom checks',chain:'Inherited HTTP check'};
const labels={
 standard:'HTTP and TCP',single:'HTTP only',opposite:'TCP and HTTP',any:'1 of 2 checks',every:'2 of 2 checks',
 majority:'2 of 3 checks',all:'All 3 checks',zero:'0 of 2 checks',excess:'3 of 2 checks',negative:'−1 of 2 checks',
 conjunction:'List joined with and',bare:'Minimum without of',one:'1 of 1 check',repeat:'HTTP and HTTP',
 'repeated-list':'2 of 2 identical checks','repeated-majority':'2 of 3 with a repeat',missing:'Missing second check',
 'missing-list':'Missing list entry',short:'Short names',mixed:'Same check, two names',member:'A · TCP only',
 'member-none':'A · No checks','member-missing':'A · Missing check','member-min':'A · 1 of 2 checks',
 node:'Node A · TCP','node-missing':'Node A · Missing check',late:'Service declared first',parent:'Missing parent',
 'wrong-kind':'TCP parent for HTTP',self:'Self as parent',omit:'No rule specified',none:'Checks disabled',
 default:'Use default',incomplete:'Unfinished and',either:'HTTP or TCP'
};
const rows=healthExamples();
const byText=new Map(rows.map(row=>[row.text,row]));
const byId=new Map(rows.map(row=>[row.id,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const guidance={
 standard:'Compare a lost HTTP check with a lost member. Each member needs both HTTP and TCP.',
 single:'One HTTP check is configured. Compare the standard settings to add a separate TCP check.',
 opposite:'The same two checks are listed in reverse order. The pool still asks for both.',
 any:'A TCP response alone could satisfy this rule even when HTTP is failing.',
 every:'Both checks must pass for a member to satisfy the rule.',
 majority:'One failed check per member can leave two passing. Check whether the tests are independent.',
 all:'Every listed check is required. Review how one failing check affects the entire pool.',
 zero:'Use a positive minimum. To disable pool checks intentionally, review the explicit none example.',
 excess:'Only two checks are listed. Choose a reachable minimum or add a distinct check.',
 negative:'Use a positive minimum no greater than the number of distinct checks.',
 conjunction:'Use a space-separated list inside min N of { … }, or join required checks with and outside the list.',
 bare:'Include of between the minimum and the monitor list.',
 one:'Compare a single check with the equivalent direct monitor reference.',
 repeat:'List each monitor once. Repeating it does not give independent coverage.',
 'repeated-list':'Choose two distinct checks or require one check once.',
 'repeated-majority':'The two HTTP references point to the same check. Review the minimum with distinct checks.',
 missing:'The second check is undeclared. Point it at a configured monitor or supply its definition.',
 'missing-list':'A lower minimum does not define a missing monitor. Check every reference in the list.',
 short:'Review the partition for each short name. Compare fully qualified references.',
 mixed:'The short and qualified names can refer to the same monitor. Use distinct qualified references.',
 member:'A has a separate TCP setting. Check its rule before applying the pool assumption to A.',
 'member-none':'A explicitly sets its monitor to none. Do not assume the pool checks govern A.',
 'member-missing':'The override on A references a missing monitor. Restore the reference or review pool inheritance.',
 'member-min':'A has a separate minimum. Compare A with B and C before relying on the pool minimum.',
 node:'TCP service checks belong on a pool or a member with a service port. Review node health separately.',
 'node-missing':'Node A references a missing check. Review node-level health separately from pool membership.',
 late:'The pool appears before its monitor definitions. Compare the same declaration with dependencies first.',
 parent:'An HTTP parent is missing. Define the correct parent or use a compatible built-in HTTP monitor.',
 'wrong-kind':'The HTTP monitor inherits from TCP. Check the monitor type of each parent.',
 self:'The HTTP monitor points to itself. Choose a separate parent to break the cycle.',
 omit:'No pool monitor is specified. Check the effective configuration before assuming active health checks.',
 none:'Pool checks are explicitly disabled. A failed application could still receive traffic.',
 default:'Review this reference against the monitor inventory. Use an explicit path to the intended check.',
 incomplete:'Add the second monitor after and, or remove the unfinished conjunction.',
 either:'To require either check, compare min 1 of { … } with this expression.'
};
export function healthDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Select a monitor example and modeled profile.');
 const key=id.slice(row.group.length+1);
 const lines=row.text.split('\n');
 const pool=lines.find(line=>line.startsWith('ltm pool /Common/health91_pool '));
 const rule=pool.match(/ min-active-members 1 monitor (.+) \}$/)?.[1]??'Omitted';
 const member=pool.match(/ priority-group 10 monitor (.+?) \} \/Common\/health91_b:/)?.[1];
 const node=lines.find(line=>line.startsWith('ltm node /Common/health91_a ')).match(/ monitor (.+) \}$/)?.[1];
 const definitions=lines.filter(line=>line.startsWith('ltm monitor ')).map(line=>{
  const [,kind,name,parent,interval,timeout]=line.match(/^ltm monitor (\w+) \/Common\/(\w+) \{ defaults-from \/Common\/(\w+) interval (\d+) timeout (\d+) \}$/);
  return kind.toUpperCase()+' · '+name+' inherits '+parent+' · interval '+interval+' s · timeout '+timeout+' s';
 });
 const tls=row.group==='builtin'&&['majority','all'].includes(key);
 const advice=guidance[key]+(tls?' This plain HTTP service may fail an HTTPS check. Verify the protocol at the monitored port.':'');
 const request=Object.freeze({source:'192.0.2.8',destination:'198.51.100.95',port:80});
 return Object.freeze({...row,base:modeledBaseline(profile),profile,rule,member,node,
  definitions:Object.freeze(definitions),advice,request,deploymentEnabled:false});
}
export function healthForInputs(base,text,profile){
 const row=byText.get(text);
 return row&&profiles.includes(profile)&&base===modeledBaseline(profile)?healthDraft(row.id,profile):null;
}
function candidate(row){
 if(!row?.repair)return null;
 const key=row.id.slice(row.group.length+1);
 const alternatives={conjunction:'any',bare:'any',either:'any','missing-list':'any',zero:'any',
  negative:'any',excess:'every','member-missing':'member'};
 return byId.get(alternatives[key]?row.group+'-'+alternatives[key]:row.repair);
}
// This pair is a proposal only. serviceComparison checks the exact receipts
// from both profiles before offering the comparison in the review.
export function healthPair(base,text,profile){
 const row=healthForInputs(base,text,profile),other=candidate(row);
 if(!other||other.text===text)return null;
 const key=row.id.slice(row.group.length+1);
 const difference={
  zero:'This changes the minimum from zero to one. It enables a health requirement.',
  negative:'This raises the minimum to one check.',
  excess:'This lowers the minimum to two, keeping both existing checks.',
  'member-missing':'This points the override at TCP. It does not require HTTP on A.',
  'missing-list':'This substitutes the TCP check while keeping the minimum at one.',
  node:'This removes the node override. Check whether a separate node check is needed.',
  'node-missing':'This removes the missing node check. Confirm the intended node policy separately.'
 }[key]??'';
 const advice=[row.advice,difference,'Compare “'+other.label+'” in the same monitor family. Check the intended health policy before adopting it.'].filter(Boolean).join(' ');
 return [advice,other.text];
}
export async function healthComparison(base,text,profile){
 if(!healthForInputs(base,text,profile))return null;
 const {serviceComparison}=await import('./rc91-service-comparison.mjs');
 return serviceComparison(base,text,profile);
}

function describe(row){
 const box=el('section'),list=el('ul');
 box.className='siteDiagram';
 box.setAttribute('aria-label','Declared monitor settings');
 function card(label,...lines){
  const item=el('li');
  item.append(el('strong',label),...lines.map(line=>el('span',line)));
  list.append(item);
 }
 card('Pool rule',row.rule,...(row.member?['Member A · '+row.member]:[]),...(row.node?['Node A · '+row.node]:[]));
 card('HTTP service · 198.51.100.95:80','A and B · priority 10','C · priority 5','Minimum active members · 1','All three use port 8080.');
 if(row.definitions.length)card('Custom monitors',...row.definitions);
 box.append(list,el('p',row.advice),el('p','The pool rule checks each member. The priority minimum counts members. Trace a request after verification to compare a loss of checks with normal eligibility. No probes are sent.'));
 return box;
}
export function healthReview(row){
 const review=el('details');
 review.id='vHealthReview';review.open=true;
 review.append(el('summary','Configured pool health checks'),describe(row));
 return review;
}
export function mountHealthBuilder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vHealth'+key;
  label.append(select);settings.append(label);
  return select;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Monitor family'),choice=field('Case','Health check rule');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [id,title] of Object.entries(groups))group.add(new Option(title,id));
 const preview=el('details'),code=el('pre'),map=el('div'),error=el('p'),note=el('p');
 map.id='vHealthMap';code.id='vHealthPreview';
 note.setAttribute('role','status');error.setAttribute('role','alert');
 preview.append(el('summary','Preview configuration'),code);
 const check=el('button','Verify monitors offline'),reset=el('button','Preview alternative rule');
 check.type=reset.type='button';
 check.id='vHealthGenerate';reset.id='vHealthStandard';
 root.replaceChildren(el('p','Compare how one monitor rule affects three pool members. Some examples contain deliberate errors.'),
  settings,note,map,preview,check,reset,error);
 const current=()=>healthDraft(choice.value,profile.value);
 function render(){
  const row=current();
  code.textContent=row.text;
  map.replaceChildren(describe(row));
  reset.hidden=!row.repair;
  error.textContent=note.textContent='';
 }
 function populate(key='standard'){
  choice.replaceChildren(...rows.filter(r=>r.group===group.value).map(r=>new Option(labels[r.id.slice(r.group.length+1)]??r.label,r.id)));
  const next=group.value+'-'+key;
  choice.value=byId.has(next)?next:group.value+'-standard';
  render();
  if(next!==choice.value)note.textContent='No matching example in this family. Its standard rule is shown.';
 }
 group.onchange=()=>{
  pending();
  const previous=byId.get(choice.value);
  populate(previous.id.slice(previous.group.length+1));
 };
 profile.onchange=choice.onchange=()=>{pending();render()};
 reset.onclick=()=>{
  const target=candidate(current());
  if(!target)return;
  pending();group.value=target.group;populate(target.id.slice(target.group.length+1));
  note.textContent='Only the preview changed to “'+target.label+'”. Verify this example separately to replace the editor contents.';
 };
 check.onclick=async()=>{
  if(check.disabled)return;
  const row=current();check.disabled=true;
  try{await apply(row.profile,row.base,row.text)}
  catch{error.textContent='Unable to verify these monitor settings. Check the draft and retry.'}
  finally{check.disabled=false}
 };
 populate();
}
