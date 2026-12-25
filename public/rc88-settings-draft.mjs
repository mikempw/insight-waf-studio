// Isolated setting rehearsal for the seven VE reviews. The replay always
// uses the user's exact input. Prior stanzas below are constraints, never
// default values to append to a missing baseline.
import {boundMergeRecovery} from './rollback-evidence.mjs';

const version='17.5.1.6',build='0.0.25';
const profile='asm,ltm';
const definitions={
 analytics:['analytics global-settings',
  'offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514',
  'offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0',
  'Check that the analytics entry already exists and all three effective fields were read back. Initial creation left a residual entry on the VE. Log delivery is untested.'],
 schedule:['sys url-db download-schedule urldb','status false','status true',
  'Check licensing and downloads separately. The VE reported ModuleNotLicensed in one profile.'],
 ntp:['sys ntp','servers { time.example.invalid }','servers none',
  'Check reachability and clock synchronization separately. The archived server name is a placeholder.'],
 sslo:['sys provision sslo','level nominal',null,
  'Only an already nominal SSLO level can be omitted. First provisioning interrupted availability and left a residual entry on the VE. No disable command is safe to infer.']
};
export const settingsRows=Object.freeze([
 ['rc29-historical #2',profile,'analytics'],
 ['rc29-historical #3',profile,'schedule'],
 ['rc29-provisioned #3','asm,avr,cgnat,ltm,pem,sslo','sslo'],
 ['rc29-provisioned #9','asm,ltm,urldb','schedule'],
 ['ve-enabled #25','asm,ltm,sslo','sslo'],
 ['ve-verdicts #10',profile,'ntp'],
 ['ve-verdicts #57',profile,'sslo']
].map(([id,modules,kind])=>{
 const [name,body,before,scope]=definitions[kind];
 const stanza=value=>name+' { '+value+' }\n';
 const change=stanza(body);
 const prior=before?stanza(before):modules.split(',').includes('sslo')?change:null;
 return Object.freeze({id,modules,kind,name,change,prior,scope,version,build});
}));
const get=id=>settingsRows.find(s=>s.id===id);

// Display the fixed RC.91 prior-discard observation separately from the
// editable draft. Effective values are never a substitute for a prior stanza.
function priorObservation(kind){
 const shape={
  ntp:'The original NTP stanza was empty. The effective server list was empty. The example used time.example.invalid.',
  analytics:'The original analytics stanza was absent. The effective settings showed no off-box protocol or TCP addresses and port 0.',
  schedule:'The original URL database schedule stanza was absent. The effective download schedule was enabled.',
  sslo:'The original SSLO provisioning stanza was absent. The effective level was none.'
 };
 const check=kind==='sslo'?
  'This check only read SSLO settings. Neither VE tested an SSLO provisioning change or inverse in this run.':
  'MCPD accepted three validation-only transactions on each VE for this fixed example. The lab checked the forward change and inverse separately, then both together. All three transactions were discarded.';
 return 'Both lab VEs (ASM + LTM and APM + LTM) reported the same prior values for this setting. '+shape[kind]+' '+check+
  ' Nothing was committed. Restoration on a device remains unverified. This record does not cover your current configuration or edits.';
}
export function settingsGuide(id){
 const row=get(id);
 if(!row)return 'No reviewed setting for this case.';
 const companions=row.kind==='sslo'?'':'For an update, the excerpt may also contain complete, unchanged NTP, URL schedule or analytics settings within the supported scope. ';
 return 'Use a local excerpt from TMOS '+version+' build '+build+'. Include the nominal sys provision stanzas for '+
  row.modules.split(',').join(', ')+', optionally sys global-settings with hostname, and the current setting. '+companions+
  'The text stays in this tab. Omitted fields cannot establish prior values. Do not fill them from lab defaults. '+row.scope;
}
const hex=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(text))),v=>v.toString(16).padStart(2,'0')).join('');
const normalized=text=>text.replace(/([{}])/g,' $1 ').trim().replace(/\s+/g,' ');
const check=value=>{if(!value)throw Error('Unverified setting')};

// Match platform_recovery::identify without rewriting the user's snapshot.
// Only the prior listing can vary in order. The proposal and inverse stay fixed.
function explicitReadback(name,stanza){
 for(const [key,,prior] of [definitions.ntp,definitions.schedule]){
  if(name===key)return stanza===key+' { '+prior+' }';
 }
 if(name!==definitions.analytics[0])return false;
 const fields=stanza.slice(name.length+3,-2).split(' ');
 if(fields.length!==6)return false;
 const required=new Set(['offbox-protocol none','offbox-tcp-addresses none','offbox-tcp-port 0']);
 for(let i=0;i<fields.length;i+=2){
  if(!required.delete(fields[i]+' '+fields[i+1]))return false;
 }
 return required.size===0;
}

// Recognize only the isolated Rust transition grammar, including a multiline
// equivalent. Reject duplicate stanzas, hidden commands and extra fields.
// Never strip unrecognized material to turn a larger baseline into a pass.
function readPrior(row,base,proposal){
 if(typeof base!=='string'||base.length>16384||!base.trim())return null;
 const text=base.replace(/^#TMSH-VERSION: 17\.5\.1\.6\r?\n/,'');
 if(/[^A-Za-z0-9.{} \t\r\n-]/.test(text))return null;
 const parts=normalized(text).split(' '),expected=row.modules.split(',');
 const entries=new Map();
 for(let i=0;i<parts.length;){
  const start=i;
  while(i<parts.length&&parts[i]!=='{')i++;
  if(i===start||i===parts.length)return null;
  const key=parts.slice(start,i).join(' ');
  let depth=1;
  i++;
  while(i<parts.length&&depth){
   const t=parts[i++];
   if(t==='{')depth++;
   if(t==='}')depth--;
  }
  if(depth||entries.has(key))return null;
  entries.set(key,parts.slice(start,i).join(' '));
 }
 for(const m of expected){
  const key='sys provision '+m;
  if(entries.get(key)!==key+' { level nominal }')return null;
  if(key!==row.name)entries.delete(key);
 }
 const global=entries.get('sys global-settings');
 if(global&&!/^sys global-settings \{ hostname [a-zA-Z0-9.-]{1,253} \}$/.test(global))return null;
 entries.delete('sys global-settings');
 if(!entries.has(row.name))return null;
 const current=entries.get(row.name);
 if(current===normalized(proposal))return entries.size===1?'omit':null;
 if(!row.prior||row.kind==='sslo')return null;
 for(const [name,stanza] of entries){
  if(!explicitReadback(name,stanza))return null;
 }
 return 'update';
}
function validServer(value){
 return typeof value==='string'&&value.length<=253&&value.includes('.')&&
  value.split('.').every(s=>s.length&&s.length<=63&&!/[^a-z0-9-]/.test(s)&&!s.startsWith('-')&&!s.endsWith('-'))&&
  /^[a-z]{2,}$/.test(value.split('.').at(-1));
}
const result=(status,message,extra={})=>Object.freeze({status,message,proposal:'',inverse:'',
 rollbackVerified:false,...extra,nativeVerified:false,eligible:false,deploymentEnabled:false});
const blocked=message=>result('BLOCKED',message);

export async function settingsDraft(id,base,inspect=inspectLocal,options={}){
 const row=get(id);
 if(!row)return blocked('Select a reviewed setting.');
 if(!row.prior)return blocked(row.scope);
 if(!options||typeof options!=='object'||Object.keys(options).some(k=>k!=='server'||row.kind!=='ntp'))
  return blocked('Only the NTP server name can be edited.');
 let proposal=row.change;
 if(row.kind==='ntp'&&Object.hasOwn(options,'server')){
  const server=options.server;
  if(!validServer(server))return blocked('Enter one lowercase DNS hostname for the NTP server.');
  proposal='sys ntp { servers { '+server+' } }\n';
 }
 const action=readPrior(row,base,proposal);
 if(!action)return blocked('The supplied baseline is missing or outside the reviewed transition. '+settingsGuide(id));
 try{
  const [baseline,change]=await Promise.all([hex(base),hex(proposal)]);
  const verify=async inverse=>{
   const tx=structuredClone(await inspect({mode:inverse?9:1,strict:true,base,change:proposal,
    network:'',target:version+(inverse?'\n'+inverse:'')}));
   const r=tx.change_report,h=r.sha256;
   check(tx.mode==='merge'&&tx.strict===true&&tx.native_verified===false&&tx.network_objects===0&&
    tx.target_version===version&&r.mode==='merge'&&r.strict===true&&r.target===version&&
    r.schema==='bigip-offline/change-review-v1'&&h.baseline===baseline&&h.proposal===change&&h.network===null&&
    r.status===tx.status&&r.forward_status===tx.forward_status&&tx.forward_status===tx.status&&
    tx.finding_count===tx.findings.length&&r.finding_count===tx.findings.length&&
    tx.changes.length===1&&tx.changes[0].object===row.name&&
    tx.changes[0].action===(action==='omit'?'unchanged':'update')&&
    tx.manual_rollback.status===(inverse?'PASS':'NOT_REQUESTED')&&r.rollback.manual===tx.manual_rollback.status&&
    r.rollback.generated===tx.generated_rollback.status&&tx.result_objects===tx.baseline_objects);
   const omit=action==='omit';
   for(const gate of [tx.rollback_gate,r.rollback.gate]){
    check(gate.required===!omit&&gate.verified===!omit&&gate.source===(omit?'none':inverse?'supplied':'generated')&&
     gate.status===(omit?'NO_CHANGE':'VERIFIED'));
   }
   if(omit){
    check(r.net_changes===0&&tx.status==='REVIEW'&&r.decision==='REVIEW'&&
     tx.findings.length===1&&tx.findings[0].code==='OPAQUE'&&tx.findings[0].level==='REVIEW'&&
     h.rollback===null&&tx.generated_rollback.status==='NOT_RUN'&&tx.generated_rollback.script===undefined);
   }else{
    check(r.net_changes===1&&tx.status==='PASS'&&r.decision==='READY_FOR_REVIEW'&&tx.findings.length===0&&
     tx.generated_rollback.script==='modify '+row.name+' '+definitions[row.kind][2]+'\n'&&
     tx.generated_rollback.matches_baseline===true&&tx.generated_rollback.status==='PASS'&&
     tx.generated_rollback.native_verified===false&&tx.generated_rollback.command_count===1);
   }
   return tx;
  };
  const generated=await verify();
  if(action==='omit')return result('OMIT','The supplied setting already matches. Leave it out of the proposal. Confirm the current state before use.',{baseline});
  check(await boundMergeRecovery(generated,base,proposal));
  const inverse=generated.generated_rollback.script;
  const supplied=await verify(inverse);
  const manual=supplied.manual_rollback,step=manual.steps[0];
  check(supplied.change_report.sha256.rollback===generated.change_report.sha256.rollback&&
   manual.matches_baseline===true&&manual.residual_objects.length===0&&manual.steps.length===1&&
   step.action==='modify'&&step.object===row.name&&step.status==='STAGED'&&step.step===1);
  return result('PASS','Offline replay restored the supplied setting. The full configuration and appliance recovery remain unverified. '+row.scope,
   {baseline,proposal,inverse,rollbackVerified:true});
 }catch{
  return blocked('The strict offline replay could not verify this excerpt. Keep the change on hold.');
 }
}

function inspectLocal(data){
 return new Promise((resolve,reject)=>{
  const worker=new Worker('/offline-worker.js');
  const timer=setTimeout(()=>finish(null),10000);
  function finish(value){
   clearTimeout(timer);
   worker.terminate();
   if(value)resolve(value);else reject(Error('Offline worker unavailable'));
  }
  worker.onmessage=e=>finish(e.data);
  worker.onerror=()=>finish(null);
  try{worker.postMessage(data)}catch{finish(null)}
 });
}

export function settingsPanel(row,inspect=inspectLocal){
 const el=(name,value='')=>{const e=document.createElement(name);e.textContent=value;return e};
 const item=get(row?.sources?.[0]?.[1]);
 const box=el('details');
 box.append(el('summary','Check your current setting offline'));
 if(!item||row.modules!==item.modules||row.version!==version||row.build!==build||
    row.reviewAction!=='platform'||row.platformExample?.change!==item.change){
  box.append(el('p','This setting does not match a reviewed profile.'));
  return box;
 }
 box.append(el('strong','Recorded VE checks · TMOS '+version+' build '+build),el('p',priorObservation(item.kind)));
 if(!item.prior){box.append(el('p',item.scope));return box}
 box.append(el('p',settingsGuide(item.id)));
 const input=el('textarea'),label=el('label','Current settings excerpt');
 input.rows=6;input.maxLength=16384;input.spellcheck=false;
 label.append(input);box.append(label);
 let host;
 if(item.kind==='ntp'){
  host=el('input');host.value='time.example.invalid';host.spellcheck=false;
  const server=el('label','Proposed NTP server');server.append(host);box.append(server);
 }
 const button=el('button','Check setting and inverse'),output=el('div');
 button.type='button';output.setAttribute('aria-live','polite');
 let revision=0;
 const reset=()=>{revision++;output.replaceChildren()};
 input.oninput=reset;
 if(host)host.oninput=reset;
 button.onclick=async()=>{
  const token=++revision,base=input.value,server=host?.value;
  output.replaceChildren(el('p','Checking locally…'));button.disabled=true;
  try{
   const r=await settingsDraft(item.id,base,inspect,host?{server}:{});
   if(token!==revision||base!==input.value||server!==host?.value)return;
   output.replaceChildren(el('strong',r.status==='PASS'?'Modeled setting restored':r.status==='OMIT'?'Omit this setting':'Change blocked'),el('p',r.message));
   if(r.status==='PASS')output.append(el('strong','Proposed configuration'),el('pre',r.proposal),
    el('strong','Modeled inverse'),el('pre',r.inverse));
  }finally{button.disabled=false}
 };
 box.append(button,output);
 return box;
}
