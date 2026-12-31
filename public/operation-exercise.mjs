// Local examples and scoped text comparisons only. The form provides a
// typed operation, never a command, a transport, a receipt or a target.
import {extendedOperation} from './extended-operations.mjs';
import {examples as first} from './operation-examples-a.mjs';
import {examples as second} from './operation-examples-b.mjs';

const examples=[...first,...second],limit=65536;
const check=(ok,reason)=>{if(!ok)throw Error(reason)};
const sampleFor=({module,task})=>examples.find(s=>s.module===module&&s.task===task);
const command=(s,verbs)=>typeof s==='string'&&s.length<=1024&&verbs.includes(s.split(' ')[0])&&
 /^[A-Za-z0-9_./:{} -]+$/.test(s);

// Deliberately narrower than a device export. No quoting, interpolation,
// scripts, credential properties or inline key material. Never echo a
// rejected listing, expose it as a report or persist it in the plan.
function snippet(text){
 const reason='Use a short, sanitized object listing like the example. Remove credentials, scripts and key material.';
 check(typeof text==='string'&&text.length<=limit&&text.trim().length>0,reason);
 const raw=text.replaceAll('\r\n','\n');
 check(!/[^A-Za-z0-9_./:{} \t\n-]/.test(raw)&&!/:\/\/|-----|(?:^|\s)(?:create|modify|delete|run|load|save|submit|tmsh)\s/i.test(raw),reason);
 check(!/\b(?:password|passphrase|secret|token|credential|authorization|admin-dn|private-key|key-data|api-key|encrypted-password)\b/i.test(raw),reason);
 check(!/(?:^|\s)key\s+(?!\/?Common\/default\.key(?:\s|$))/i.test(raw),reason);
 check(!/sys\s+file\s+ssl-key\s+(?!\/?Common\/default\.key\s+\{\s*\})/i.test(raw),reason);
 return raw;
}
function typed(draft){
 const {module,task,object,value,address}=draft;
 const op=extendedOperation(module,task);
 check(op,'Choose a registered operation.');
 const row={module,task,object,value,...(op.addressLabel?{address}:{})};
 row.command=op.compile(row);
 check(command(row.command,['create','modify'])&&op.parse(row.command),'Check the typed fields and try again.');
 return {op,row};
}

// In these held forms the appliance parser accepts configuration text
// where it refused an inline command. Keep these bytes out of TMSH batches.
const formats=new Map([
 ['ltm/iRule',()=> 'when HTTP_REQUEST { return }'],
 ['irules/Rule reference',()=> 'when HTTP_REQUEST { return }'],
 ['cgnat/LSN pool',r=>'members { '+r.value+' }'],
 ['lc/Link',r=>'datacenter '+r.value+' router-addresses { '+r.address+' }'],
 ['cgnat/Translation settings',r=>'mode napt members { '+r.value+' } translation-port-range 4000-5000 client-connection-limit 100'],
 ['pem/Enforcement policy',r=>'status enabled rules { '+r.value+' { precedence 10 gate-status enabled } }'],
 ['fps/Protection profile',r=>'description '+r.value]
]);
export function usesDeclaration(input){
 return formats.has(input.module+'/'+input.task);
}
export function previewDeclaration(input){
 if(!usesDeclaration(input))return null;
 const {op,row}=typed(input);
 const body=formats.get(op.module+'/'+op.task)(row);
 const key=op.kind+' '+row.object;
 return op.kind==='ltm rule'?key+' {\n    '+body+'\n}\n':key+' { '+body+' }\n';
}

// Validate each prerequisite independently. Only built-in example rows can
// supply dependencies that must be created earlier in the same batch.
export function exerciseOperation(draft,before,after){
 const base=snippet(before),post=snippet(after);
 const sample=sampleFor(draft);
 check(sample,'Choose an operation with an available example.');
 const rows=[],undo=[],findings=[];
 let matched=true,unchangedRefused=true,duplicateRefused=true,existingRefused=true;
 for(const entry of [...(sample.prior||[]),draft]){
  const {op,row}=typed(entry);
  const match=op.readback(row,post,base)===true;
  matched=matched&&match;
  if(!match)findings.push(op.task+' · The expected listing does not match the draft. Check names, settings and dependencies.');
  // The unchanged preimage and an ambiguous double listing must both
  // fail, even if the expected object is present somewhere in the text.
  if(op.readback(row,base,base)!==false)unchangedRefused=false;
  if(op.readback(row,post+'\n'+post,base)!==false)duplicateRefused=false;
  try{
   const inverse=op.inverse(row,base,rows);
   check(!op.hold&&command(inverse,['delete','modify'])&&
    (!op.validUndo||op.validUndo(row,inverse,base)), 'Inverse unavailable');
   undo.unshift(inverse);
   // Reusing a post-change state as the starting point must not yield a
   // second create or an inverse for an edit that has already happened.
   try{op.inverse(row,post,rows);existingRefused=false}catch{}
  }catch{
   findings.push(op.task+' · '+(op.hold||'No supported inverse from this starting state. Check provisioning, dependencies and the original settings.'));
  }
  rows.push(row);
 }
 if(!unchangedRefused||!duplicateRefused||!existingRefused)
  findings.push('A negative control was accepted. Do not use this recovery preview.');
 return {status:findings.length?'HOLD':'MATCH',matched,findings,
  commands:rows.map(r=>r.command),inverse:findings.length?[]:undo,
  controls:{unchangedRefused,duplicateRefused,existingRefused:undo.length===rows.length?existingRefused:null},
  nativeVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
}

// Only the worked example can show this recorded sequence. Keep the two
// transactions separate from the draft, report.inverse and delivery plan.
function accessExample(el){
 const panel=el('details');
 const steps=['Access policy','Access profile'].map(task=>typed(extendedOperation('apm',task)).row.command);
 panel.append(el('summary','How both lab VEs restored the linked APM example'),
  el('p','The lab created both objects in one transaction. The profile also requires the default log setting.'),
  el('pre',steps.join('\n')),
  el('p','After confirming all 13 generated objects, Studio validated a separate inverse. The profile must be removed first.'),
  el('pre','delete apm profile access /Common/qa_ap\ndelete apm policy access-policy /Common/qa_access'),
  el('p','Both TMOS 17.5.1.6 lab copies returned to their original configuration. The lab did not test sign-in or existing sessions. This record applies only to these example objects.'));
 return panel;
}

export function renderExercise({content,el,op,read}){
 const sample=sampleFor(op);
 if(!sample)return ()=>{};
 const panel=el('details'),output=el('div');
 panel.className='planVerify';
 output.setAttribute('role','status');
 const clear=()=>output.replaceChildren();
 const field=(title,value)=>{
  const label=el('label',title),area=el('textarea');
  area.value=value;area.rows=6;area.maxLength=limit;
  area.spellcheck=false;area.autocomplete='off';area.oninput=clear;
  label.append(area);panel.append(label);
  return area;
 };
 const button=(text,action)=>{
  const b=el('button',text);
  b.type='button';b.onclick=action;return b;
 };
 panel.append(el('summary','Practice inverse and readback checks offline'),
  el('p','Use short, sanitized snippets only. Do not paste exports, passwords, certificates or keys. These fields stay out of the plan.'),
  el('p','The worked example uses fictional listings and example form values. To check your own draft, adjust the listings to match your form.'));
 if(sample.prior?.length)panel.append(el('p','This exercise includes fixed prerequisites · '+
  sample.prior.map(r=>r.task+' '+r.object).join(', ')+'.'));
 const before=field('Starting listing',sample.before);
 const after=field('Expected listing after the change',sample.after);
 function run(example){
  clear();
  try{
   const draft=example?op:read();
   check(draft?.module===op.module&&draft.task===op.task,'Reopen this task and retry.');
   const report=exerciseOperation(draft,example?sample.before:before.value,example?sample.after:after.value);
   const title=example?'Worked example · ':'Draft comparison · ';
   const declaration=previewDeclaration(draft);
   output.append(el('h3',title+(report.status==='MATCH'?'Local fields matched':'Review needed')),
    el('p',declaration?'Configuration file preview':'Typed command preview'),el('pre',declaration??report.commands.join('\n')));
   if(report.inverse.length)output.append(el('p',declaration?'Possible removal for a new object only. This comparison did not run a live rollback.':'Proposed inverse in reverse order'),el('pre',report.inverse.join('\n')));
   for(const message of report.findings)output.append(el('p',message));
   if(example&&op.module==='lc'&&op.task==='Link'){
    const pair=el('details');
    pair.append(el('summary','Why the link needs a data center'),
     el('p','Both lab VEs returned 01070178:3 when the referenced data center was missing. They accepted these two declarations together during validation. Nothing was installed.'),
     el('pre','gtm datacenter '+op.value+' { description qa }\n'+declaration),
     el('p','The download assumes the data center already exists. It includes only the link. Leave an existing data center in place during recovery.'));
    output.append(pair);
   }
   if(example&&op.module==='apm'&&['Access policy','Access profile'].includes(op.task))
    output.append(accessExample(el));
   if(report.controls.unchangedRefused&&report.controls.duplicateRefused)
    output.append(el('p','The unchanged and duplicate listings were both rejected.'));
   if(report.controls.existingRefused)output.append(el('p','The changed listing was rejected as a new starting state.'));
   output.append(el('p','Only selected fields were compared for this draft. No command ran, no device was contacted and rollback remains unverified.'));
  }catch{
   output.append(el('p','Check the draft fields and use complete, sanitized listings of at most 65,536 characters each. No result is available.'));
  }
 }
 panel.append(button('Run worked example',()=>run(true)),button('Check draft against listings',()=>run(false)),
  button('Restore example listings',()=>{before.value=sample.before;after.value=sample.after;clear()}),output);
 content.append(panel);
 return clear;
}
