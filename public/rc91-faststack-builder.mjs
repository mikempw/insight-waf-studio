// Only the fixed command vectors can match a TMSH receipt. A configuration
// merge is a different input, even when it describes the same listener.
import {orderVectors,mountOrderPicker} from './rc91-profile-orders.mjs';
import {faststackVectors} from './rc91-faststack-vectors.mjs';
import {fastpathExamples} from './rc91-fastpath-examples.mjs';
import {labBase,tmshForecast} from './rc91-tmsh.mjs';

const labels=new Map(fastpathExamples().map(row=>[row.id,row.label]));
const groups={clear:'Neither side',terminating:'Client only',bridge:'Client and server',origin:'Server only'};
const controls={
 standard:'TCP and HTTP',cookie:'TCP, HTTP and cookie persistence',h2cookie:'HTTP/2 and cookie persistence',
 overlap:'FastL4 then TCP',reverse:'TCP then FastL4','http-overlap':'FastL4 and TCP with HTTP',
 'overlap-cookie':'FastL4 and TCP with HTTP and cookies','fast-cookie':'FastL4 with HTTP and cookies',
 'http-back':'FastL4 and server-side HTTP','http-front':'FastL4 and client-side HTTP',
 'split-overlap':'Client TCP and server FastL4','udp-overlap':'UDP and FastL4','udp-fast':'FastL4 over UDP',
 stock:'Built-in client SSL and TCP','stock-h2':'Built-in client SSL and HTTP/2',
 'stock-h2cookie':'Built-in client SSL, HTTP/2 and cookies','stock-fast':'Built-in client SSL and FastL4',
 'stock-http':'Built-in client SSL, FastL4 and HTTP','stock-udp':'Built-in client SSL and UDP',
 'stock-reuse':'Built-in client SSL, UDP and OneConnect','stock-overlap':'Built-in client SSL, TCP, FastL4 and cookies'
};
const drafts=[...faststackVectors(),...orderVectors].map(row=>{
 const {group,key,commands}=row;
 const kind=row.kind??key.slice(group.length+1);
 const label=row.label??labels.get(key)?.replace('Transport only',group==='clear'?'Transport only':'TLS without HTTP')??controls[kind];
 const text=commands.join('\n');
 const undo=commands.slice().reverse().map(line=>{
  const match=/^create (ltm (?:profile client-ssl|node|pool|virtual) \/Common\/qa_[a-z_]+) /.exec(line);
  return 'delete '+match[1];
 }).join('\n')+'\n';
 return Object.freeze({...row,label,kind,text,undo});
});
const byId=new Map(drafts.map(row=>[row.id,row]));
const byText=new Map(drafts.map(row=>[row.text,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
export function faststackDraft(id){
 const row=byId.get(id);
 if(!row)throw Error('Choose a transport example.');
 return row;
}
export function faststackForText(text){return byText.get(text)??null}

// Read only the fixed declarations. An omitted context stays implicit.
function attachmentSummary(row,title){
 const card=el('li'),vip=row.commands.at(-1);
 const entries=vip.split(' profiles add { ')[1].split(' } source-address-translation ')[0].split(' } persist ')[0];
 const names={clientside:'Client',serverside:'Server',all:'Both sides'};
 card.append(el('strong',title+' · '+(vip.includes(' ip-protocol udp ')?'UDP':'TCP')));
 for(const [token,profile,context] of entries.matchAll(/\/Common\/(\w+)(?: \{ (?:context (\w+) )?\})?/g))
  card.append(el('span',(names[context]??(token.includes('{')?'Empty settings':'Bare name'))+' · '+profile));
 if(vip.includes(' persist replace-all-with '))card.append(el('span','Persistence · cookie'));
 if(row.text.includes(' renegotiation disabled'))card.append(el('span','Client TLS renegotiation disabled'));
 return card;
}
function diagram(row,alternative){
 const section=el('section'),profiles=el('ul');
 section.className='siteDiagram';
 profiles.append(attachmentSummary(row,alternative?'Proposed':'Attached profiles'));
 if(alternative)profiles.append(attachmentSummary(alternative,'Alternative'));
 section.append(profiles);
 return section;
}

export function mountFaststackBuilder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,name){
  const label=el('label',name),select=el('select');
  select.id='vFaststack'+key;
  label.append(select);settings.append(label);
  return select;
 }
 const group=field('Group','TLS connections'),choice=field('Case','Transport and profiles');
 for(const [id,title] of Object.entries(groups))group.add(new Option(title,id));
 group.value='terminating';
 const details=el('details'),batch=el('pre'),undo=el('pre'),note=el('p'),hint=el('p'),error=el('p'),map=el('div');
 map.id='vFaststackMap';
 batch.id='vFaststackPreview';undo.id='vFaststackInverse';
 note.setAttribute('role','status');error.setAttribute('role','alert');
 details.append(el('summary','Preview commands and rollback'),el('strong','Forward transaction'),batch,
  el('strong','Separate rollback'),undo);
 const check=el('button','Verify example offline');
 check.type='button';check.id='vFaststackGenerate';
 const picker=mountOrderPicker({pending,apply,get:faststackDraft,diagram});
 root.replaceChildren(el('p','Start with a synthetic pool and one backend. Check a listener and its rollback separately. Some examples contain deliberate errors.'),
  settings,map,hint,details,check,note,error,picker.section);
 function display(){
  const row=faststackDraft(choice.value);
  batch.textContent=row.text;undo.textContent=row.undo;
  map.replaceChildren(diagram(row));
  const udp=row.text.includes(' ip-protocol udp ');
  hint.textContent='198.51.100.186:443 → 192.0.2.186:443. '+
   (row.text.includes('/Common/fastL4 ')?'FastL4 is a transport profile. Check compatibility with the other profiles. ':'')+
   (udp?'Port 443 alone does not establish HTTP or TLS support. ':'')+
   'No monitor or traffic check is included.';
  if(row.id==='bridge-stock'){
   hint.textContent+=' For this profile order, keep the HTTP braces. Both /Common/http { } and /Common/http { context all } worked on both VEs. Open Compare profile order and settings to check what happens when you omit braces or move a profile.';
  }
  note.textContent=error.textContent='';
 }
 function populate(kind){
  choice.replaceChildren();
  for(const [family,title] of [['fastpath','Transport and application profiles'],['fpcontrol','Profile overlaps and persistence']]){
   const section=el('optgroup');
   section.label=title;
   for(const row of drafts.filter(r=>r.group===group.value&&r.source===family))
    section.append(new Option(row.label,row.id));
   choice.append(section);
  }
  const chosen=drafts.find(r=>r.group===group.value&&r.kind===kind);
  choice.value=chosen?.id??group.value+'-fp-tcp-http';
  display();
  if(!chosen)note.textContent='This option needs client TLS. Showing TCP and HTTP.';
 }
 const pendingNote=()=>{pending();note.textContent+=' Preview only. Verify this example to replace the current editor contents.'};
 group.onchange=()=>{populate(faststackDraft(choice.value).kind);pendingNote()};
 choice.onchange=()=>{display();pendingNote()};
 check.onclick=async()=>{
  if(check.disabled)return;
  check.disabled=true;
  try{if(await apply(faststackDraft(choice.value)))note.textContent='The commands and separate rollback are loaded below. Edit either and verify again.'}
  catch{error.textContent='Unable to load this example. Check the selected settings and retry.'}
  finally{check.disabled=false}
 };
 populate('fp-tcp-http');
 return row=>{
  if(row.source==='order')return picker.sync(row);
  picker.section.open=false;group.value=row.group;populate(row.kind);
 };
}

const sha=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))),
 v=>v.toString(16).padStart(2,'0')).join('');

// A strict, supplied inverse must restore the complete synthetic inventory.
// No recorded forward acceptance can substitute for these independent checks.
export async function boundFaststackUndo(tx,base,text,undo){
 const report=tx?.change_report,manual=tx?.manual_rollback;
 const gate=g=>g?.source==='supplied'&&g.required===true&&g.verified===true&&g.status==='VERIFIED';
 const covered=c=>c?.scope==='change_and_dependencies'&&c.truncated===false&&c.gap_count===0&&
  c.gaps?.length===0&&c.indexed_only===0;
 function staged(commands,steps){
  const lines=commands.trimEnd().split('\n');
  return Array.isArray(steps)&&steps.length===lines.length&&steps.every((step,i)=>{
   const command=step?.action+' '+step?.object;
   return step?.status==='STAGED'&&step.step===i+1&&step.line===i+1&&
    (lines[i]===command||lines[i].startsWith(command+' '));
  });
 }
 if(base!==labBase||typeof text!=='string'||typeof undo!=='string'||!text.trim()||!undo.trim()||
    tx?.mode!=='transaction'||tx.strict!==true||tx.error||
    tx.native_verified!==false||tx.applied!==false||tx.cancelled!==false||tx.target_version!=='17.5.1.6'||
    tx.status!=='PASS'||tx.forward_status!=='PASS'||!gate(tx.rollback_gate)||!gate(report?.rollback?.gate)||
    report.schema!=='bigip-offline/change-review-v1'||report.mode!==tx.mode||report.target!==tx.target_version||
    report.strict!==true||report.status!=='PASS'||report.forward_status!=='PASS'||report.coverage_gaps!==0||
    !['READY_FOR_REVIEW','REVIEW'].includes(report.decision)||report.finding_count!==0||
    !covered(tx.coverage)||!staged(text,tx.steps)||tx.steps.length!==tx.staged_count||
    tx.finding_count!==0||tx.findings?.length!==0||report.sha256?.network!==null||
    report.rollback.manual!=='PASS'||report.rollback.journal!=='PASS'||report.rollback.residual_count!==0||
    manual?.status!=='PASS'||manual.matches_baseline!==true||manual.residual_objects?.length!==0||
    !covered(manual.coverage)||!staged(undo,manual.steps))return false;
 return report.sha256?.baseline===await sha(base)&&report.sha256.proposal===await sha(text)&&report.sha256.rollback===await sha(undo);
}

const safe=r=>r?.eligible===false&&r.rollbackVerified===false&&r.deploymentEnabled===false&&r.nativeVerified===false;
export async function faststackEvidence(base,text){
 const row=byText.get(text);
 if(!row||base!==labBase)return null;
 const {pairedFaststack}=await import('./rc91-faststack-evidence.mjs');
 const observed=await pairedFaststack(text);
 if(!safe(observed)||observed.id!==row.id||observed.validationOnly!==true||
   observed.version!=='17.5.1.6'||observed.build!=='0.0.25'||observed.baselineSha256!==await sha(base)||
   observed.proposalSha256!==await sha(text))return null;
 const bucket=observed.status==='ACCEPTED'?'A':observed.status==='MCPD_REJECTED'?'R':'?';
 let comparison=null;
 const alt=observed.alternative;
 if(safe(alt)&&bucket!=='?'&&alt.trafficReview===(bucket==='A')&&alt.text!==text&&byText.has(alt.text)){
  const answer=await pairedFaststack(alt.text);
  if(safe(answer)&&answer.status==='ACCEPTED'&&answer.strict==='PASS'&&!answer.alternative)
   comparison=Object.freeze({text:alt.text,advice:alt.advice,trafficReview:alt.trafficReview});
 }
 return Object.freeze({id:row.id,faststack:true,status:observed.status,code:observed.code,bucket,
  trafficReview:bucket==='A'&&(!!alt||observed.strict!=='PASS'),comparison,nativeVerified:false,
  validationOnly:true,rollbackVerified:false,eligible:false,deploymentEnabled:false});
}

// Compare without touching the proposal, current rollback, saved report or
// determination. The separate editor replacement always requires confirmation.
export function faststackComparison(record,{current,inspect,load}){
 const other=record.comparison,row=faststackForText(other.text);
 const section=el('section'),title=el('strong',other.trafficReview?'Traffic comparison':'Compare a correction');
 section.id='vFaststackComparison';
 const details=el('details'),button=el('button','Check alternative offline'),open=el('button','Load alternative'),result=el('p');
 button.type=open.type='button';result.setAttribute('role','status');
 open.hidden=true;
 details.append(el('summary','Compare the alternative batch'),el('strong','Proposed listener'),
  el('pre',faststackDraft(record.id).commands.at(-1)),el('strong','Alternative commands'),el('pre',row.text),
  el('strong','Alternative rollback'),el('pre',row.undo));
 section.append(title,el('p',other.advice),diagram(faststackDraft(record.id),row),details,button,result,open);
 const stale=()=>{result.textContent='The review changed. Verify the proposal again.';open.hidden=true};
 button.onclick=async()=>{
  if(!current()){stale();return}
  button.disabled=true;open.hidden=true;
  result.textContent='Checking the separate batch and rollback…';
  try{
   const [forward,manual]=await Promise.all([inspect(7,labBase,row.text,'17.5.1.6'),
    inspect(8,labBase,row.text,'17.5.1.6\n'+row.undo)]);
   const forecast=await tmshForecast(forward,labBase,row.text,(b,t)=>inspect(7,b,t,'17.5.1.6'));
   const ok=forecast==='ACCEPTANCE_POSSIBLE'&&forward.status==='PASS'&&await boundFaststackUndo(manual,labBase,row.text,row.undo);
   if(!current()){stale();return}
   result.textContent='Both lab VEs accepted the alternative forward batch for validation only. '+
    (ok?'Its separate rollback restored the synthetic baseline. ':'Its offline checks still require review. ')+
    'Your proposal and rollback are unchanged. Traffic and live recovery remain unverified.';
   open.hidden=false;
  }catch{result.textContent='Alternative check incomplete. Your proposal is unchanged.'}
  finally{button.disabled=false}
 };
 open.onclick=()=>{if(current())return load(row);stale()};
 return section;
}
