import {boundMergeRecovery,accessRecoveryAdvice} from './rollback-evidence.mjs';
import {mergeExamples} from './merge-examples.mjs';
import {taskEvidence} from './task-evidence.mjs';

// Both recorded ASM + LTM exports contradicted the requested mode for
// fixture 44. A modeled inverse alone cannot verify service enforcement.
const modeMismatch='7f79c00b46c9c71c5bda55c85d7c90b06652edced49b90aee77aa56f7631bcbb';
function transparentService(result,text){
 const changes=result.changes??[];
 return changes.some(c=>c.object?.startsWith('asm policy ')&&c.fields?.includes('blocking-mode'))&&
  changes.some(c=>c.object?.startsWith('ltm virtual '))&&
  /\bblocking-mode\s+"?disabled\b/.test(text.replace(/^[ \t]*#.*$/gm,''));
}

// Edits receive advice from the current worker findings only. Never rewrite a
// customer's policy, capacity threshold or rate limit to match a lab control.
const guidance=new Map([
 ['MONITOR_ZERO','Check the inherited monitor settings. For periodic checks, choose a positive interval and a longer timeout. Test both service failure and recovery.'],
 ['MONITOR_TIMING','Set the timeout longer than the interval and test how quickly an unavailable member leaves the pool.'],
 ['POOL_PRIORITY_CAPACITY','Count the eligible members in each priority group. Add capacity or choose an attainable min-active-members value. Test the loss of a primary member.'],
 ['RATE_MASK_SCOPE','Check the listener address family and the intended rate-limit grouping. Start with a positive rate and one mask. For IPv4, keep the prefix within 32 bits. Test traffic from distinct addresses.'],
 ['ASM_ASSOCIATION','Check the referenced ASM policy and the listener association. Confirm the intended policy is active and test both allowed and disallowed requests before relying on enforcement.'],
 ['ASM_DISABLED','Check which requests match this rule. If inspection is required, enable the intended active ASM policy and test its blocking mode. Review any intentional bypass separately.']
]);

function showFindings(el,report,input,text,result,valid){
 const findings=result.findings??[];
 const starts=[0];
 for(let i=0;i<text.length;i++)if(text[i]==='\n')starts.push(i+1);
 let more;
 for(const [i,f] of findings.entries()){
   if(i===6){
     more=el('details');
     more.append(el('summary','Show '+(findings.length-i)+' more findings'));
     report.append(more);
   }
   const target=more??report;
   const location=[f.level,f.code,f.object].filter(Boolean).join(' · ');
   target.append(el('p',[location,f.message,guidance.get(f.code)??f.remediation].filter(Boolean).join(' ')));
   if(f.source!=='candidate'||!Number.isSafeInteger(f.line)||f.line<1||f.line>starts.length)continue;
   const jump=el('button','Select line '+f.line+' · '+f.code);
   jump.type='button';
   jump.onclick=()=>{
     if(!valid()||!jump.isConnected)return;
     input.focus();
     input.setSelectionRange(starts[f.line-1],starts[f.line]===undefined?text.length:starts[f.line]-1);
   };
   target.append(jump);
 }
 if(result.finding_count>findings.length)
   report.append(el('p','The verifier returned '+findings.length+' of '+result.finding_count+' findings. Correct the listed issues and check again.'));
}

export function declarationReview({content,module,task,el,verifier,drafts}){
 const key=module+'/'+task;
 const history=taskEvidence(module,task);
 const practice=['ltm/Pool monitor','ltm/Create pool','ltm/Create virtual server','asm/Policy attachment'].includes(key);
 if(!history&&!practice)return;
 const example=mergeExamples.find(x=>x.tasks.includes(key));
 const panel=el('details');
 panel.className='planVerify';
 panel.append(el('summary',example||practice?'Check a lab example or edit a declaration':'Review coverage and check a declaration'));
 if(history){
   const historical=el('details');
   historical.append(el('summary','Previous lab coverage'),el('p',history.summary));
   panel.append(historical,el('p',history.next));
 }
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
 if(access)help.append(' '+accessRecoveryAdvice);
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
   const valid=()=>generation===version&&panel.isConnected&&input.value===text;
   if(!text.trim()||text.length>65536){report.textContent='Enter a declaration up to 65,536 characters.';return}
   button.disabled=true;
   report.textContent='Checking the declaration…';
   try{
     const result=await verifier.checkDeclaration(text,access);
     if(!valid())return;
     let alternative=null;
     if(!access&&result.status==='REVIEW'&&result.findings?.some(f=>
       ['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE','ASM_ASSOCIATION','ASM_DISABLED'].includes(f.code))){
       try{
         const {verifiedAlternative}=await import('./verified-alternatives.mjs');
         alternative=await verifiedAlternative(text,result,candidate=>verifier.checkDeclaration(candidate));
       }catch{} // An unavailable control must never hide the original findings.
       if(!valid())return;
     }
     const matched=example&&example.text===text;
     const baseline='sys global-settings { hostname lab.example.invalid }\n'+(access?'sys provision apm { level nominal }\n':'');
     const recovered=result.target_version==='17.5.1.6'&&result.finding_count===0&&result.findings?.length===0&&
       ['READY_FOR_REVIEW','REVIEW'].includes(result.change_report?.decision)&&await boundMergeRecovery(result,baseline,text);
     if(!valid())return;
     // Attribute the historical outcome only to the bound proposal on the
     // original example baseline. Related edits need a new appliance check.
     const mismatch=recovered&&!access&&result.change_report.sha256.proposal===modeMismatch;
     if(mismatch||recovered&&transparentService(result,text)){
       report.replaceChildren(el('h3',mismatch?'Declaration blocked':'Review required'),
         el('p',mismatch?
          'Fixture 44 requested transparent mode. Both ASM + LTM VEs on TMOS 17.5.1.6 build 0.0.25 exported blocking mode after the merge.':
          'No appliance result is attached to this input. A similar service merge changed the requested WAF mode.'),
         el('p','Check the effective WAF mode in TMSH and the exported policy on a matching sandbox. Test allowed and denied requests before and after rollback.'),
         el('p','Only the offline model restored its baseline. Keep this declaration out of deployment. No device was changed.'));
       return;
     }
     report.replaceChildren(el('h3',result.status==='FAIL'?'Declaration blocked':recovered?'Offline model passed':'Review required'));
     if(alternative){
       report.append(el('p','MCPD accepted this exact lab input for merge validation on ASM + LTM (17.5.1.6 build 0.0.25). The warning still applies.'));
     }else if(matched){
       const kind=text.includes('@EPHEMERAL@')?'template with a temporary value':'declaration';
       report.append(el('p','MCPD accepted this '+kind+' for verify-merge on '+example.modules+' (17.5.1.6 build 0.0.25).'));
     }else report.append(el('p','No appliance result is attached to this input.'));
     report.append(el('p','No device was changed. This does not demonstrate runtime behavior or live rollback. The plan remains separate.'));
     if(access)report.append(el('p','Authentication, session behavior and policy publication require separate testing.'));
     if(recovered){
       const undo=el('details');
       undo.append(el('summary','View modeled rollback'),el('pre',result.generated_rollback.script));
       report.append(undo);
     }
     if(!recovered){
       report.append(el('p','Rollback is unverified. Keep this operation out of deployment.'));
       if(result.status==='PASS')report.append(el('p','Studio could not confirm this declaration and its rollback together. Use a secure browser context and check the current draft again.'));
     }
     showFindings(el,report,input,text,result,valid);
     if(alternative){
       const {before,after,candidate,reason,undo,destination,behavior,objectCount}=alternative;
       const preview=el('details');
       preview.append(el('summary','Preview alternative rollback'),
         el('p','This lab example creates '+objectCount+' objects. Its inverse removes only these new objects. Never use this undo for existing objects.'),
         el('pre',undo));
       const use=el('button','Try verified alternative');
       use.type='button';
       report.append(el('h4','Verified lab alternative'),el('p',reason),
         el('pre',before+' → '+after),preview,el('p','Sandbox test still needed. '+behavior),
         el('p','Only the practice declaration will change. The original stays under review.'),use);
       use.onclick=()=>{
         if(generation!==version||input.value!==text||!use.isConnected)return;
         input.value=candidate;
         reset();
         const recovery=el('details');
         recovery.append(el('summary','View modeled rollback'),el('pre',undo));
         const restore=el('button','Restore original declaration');
         restore.type='button';
         restore.onclick=()=>{
           if(!restore.isConnected||input.value!==candidate)return;
           input.value=text;
           reset();
           report.append(el('p','Original restored. Check it again to review its warning.'));
         };
         report.append(el('h3','Alternative passed offline verification'),
           el('p','The generated rollback restored the lab baseline in the offline model. Operational review is still required.'),
           el('p','RC.86 #'+destination+' passed MCPD merge validation on ASM + LTM (17.5.1.6 build 0.0.25). Runtime behavior and live rollback require separate checks.'),
           el('p','This practice draft stays outside your change plan. No device was changed.'),
           recovery,el('p','Sandbox test still needed. '+behavior),restore);
       };
     }
   }catch{
     if(valid())report.textContent='Unable to check this declaration. No verification was recorded.';
   }finally{button.disabled=false}
 };
 panel.append(help);
 if(practice){
   const saved=key+'/before-example';
   const choose=el('button','Explore lab warnings');
   const revert=el('button','Restore my draft');
   choose.type=revert.type='button';
   revert.hidden=!drafts.has(saved);
   revert.onclick=()=>{
     if(!drafts.has(saved))return;
     input.value=drafts.get(saved);
     drafts.delete(saved);
     revert.hidden=true;
     reset();
   };
   choose.onclick=async()=>{
     choose.disabled=true;
     try{
       const {warningExamples}=await import('./verified-alternatives.mjs');
       if(!panel.isConnected)return;
       const samples=warningExamples(key);
       const title=el('label','Lab warning');
       const select=el('select');
       for(const {label} of samples)select.append(el('option',label));
       title.append(select);
       const load=el('button','Load warning example');
       load.type='button';
       load.onclick=()=>{
         if(!drafts.has(saved))drafts.set(saved,input.value);
         revert.hidden=false;
         input.value=samples[select.selectedIndex].text;
         reset();
         report.textContent='Example loaded. Check the declaration to see the warning and a tested alternative.';
       };
       choose.replaceWith(title,load);
     }catch{
       choose.disabled=false;
       choose.textContent='Lab examples unavailable. Try again';
     }
   };
   panel.append(choose,revert);
 }
 panel.append(label,button);
 if(example){
   const restore=el('button','Restore lab example');
   restore.type='button';
   restore.onclick=()=>{input.value=example.text;reset()};
   panel.append(restore);
 }
 panel.append(report);
 content.append(panel);
}
