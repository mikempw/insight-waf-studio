import {mergeRecovery} from './rollback-evidence.mjs';
import {mergeExamples} from './merge-examples.mjs';
import {taskEvidence} from './task-evidence.mjs';

export function declarationReview({content,module,task,el,verifier,drafts}){
 const key=module+'/'+task;
 const history=taskEvidence(module,task);
 if(!history)return;
 const example=mergeExamples.find(x=>x.tasks.includes(key));
 const panel=el('details');
 panel.className='planVerify';
 panel.append(el('summary',example?'Check a lab example or edit a declaration':'Review coverage and check a declaration'));
 const historical=el('details');
 historical.append(el('summary','Previous lab coverage'),el('p',history.summary));
 panel.append(historical,el('p',history.next));
 const label=el('label','BIG-IP configuration declaration');
 const input=el('textarea');
 input.rows=8;input.spellcheck=false;input.maxLength=65536;
 input.value=drafts.get(key)??example?.text??'';
 input.placeholder='Paste a sanitized bigip.conf declaration with its dependencies.';
 label.append(input);
 const access=module==='apm'&&['Access profile','Access policy'].includes(task);
 const help=el('p',(access?
   'This exercise assumes APM is provisioned at the nominal level in a synthetic lab configuration. It checks the policy and profile link only. ':
   'Separate offline exercise using an empty lab baseline. ')+
   'Keep secrets out. Drafts stay in this tab and are excluded from the change plan.');
 if(example?.text.includes('@EPHEMERAL@'))help.append(' The lab generated a temporary value on the VE. Leave the placeholder intact.');
 const report=el('div');
 report.setAttribute('role','status');
 let version=0;
 const reset=()=>{
   version++;
   report.replaceChildren();
   drafts.set(key,input.value);
 };
 input.oninput=reset;
 const button=el('button','Check declaration offline');
 button.type='button';
 button.onclick=async()=>{
   reset();
   const generation=version,text=input.value;
   if(!text.trim()||text.length>65536){report.textContent='Enter a declaration up to 65,536 characters.';return}
   button.disabled=true;
   report.textContent='Checking the declaration…';
   try{
     const result=await verifier.checkDeclaration(text,access);
     if(generation!==version||!panel.isConnected)return;
     const matched=example&&example.text===text;
     const blocked=!mergeRecovery(result)||result.change_report?.decision==='BLOCK';
     report.replaceChildren(el('h3',result.status==='FAIL'?'Declaration blocked':blocked?'Review required':'Offline model passed'));
     if(matched){
       const kind=text.includes('@EPHEMERAL@')?'template with a temporary value':'declaration';
       report.append(el('p','MCPD accepted this '+kind+' for verify-merge on '+example.modules+' (17.5.1.6 build 0.0.25).'));
     }else report.append(el('p','No appliance result is attached to this input.'));
     report.append(el('p','No device was changed. This does not demonstrate runtime behavior or live rollback. The plan remains separate.'));
     if(access)report.append(el('p','Authentication, session behavior and policy publication require separate testing.'));
     if(!blocked){
       const undo=el('details');
       undo.append(el('summary','View modeled rollback'),el('pre',result.generated_rollback.script));
       report.append(undo);
     }
     if(!mergeRecovery(result))report.append(el('p','Rollback is unverified. Keep this operation out of deployment.'));
     for(const f of (result.findings||[]).slice(0,6))
       report.append(el('p',[f.code,f.message,f.remediation].filter(Boolean).join(' ')));
   }catch{
     if(generation===version)report.textContent='Unable to check this declaration. No verification was recorded.';
   }finally{button.disabled=false}
 };
 panel.append(help,label,button);
 if(example){
   const restore=el('button','Restore lab example');
   restore.type='button';
   restore.onclick=()=>{input.value=example.text;reset()};
   panel.append(restore);
 }
 panel.append(report);
 content.append(panel);
}
