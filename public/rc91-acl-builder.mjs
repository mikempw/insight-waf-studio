// Fixed TMSH previews. Outcomes come only from the verifier's paired lookup.
import {aclVectors,aclControlVectors} from './rc91-acl-vectors.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const groups={
 enforced:['Enforced AFM and LTM','The virtual server references an enforced firewall policy.'],
 staged:['Staged AFM and LTM','The policy is attached for staging only.'],
 list:['Address list and rule list','A firewall rule refers to the client address list.'],
 policy:['Firewall policy and lists','A firewall policy refers to a rule list that uses the client address list.'],
 scope:['Scope comparisons','Isolate a firewall object or compare literal addresses with list references.']
};
const labels={
 forward:'Create the objects',canonical:'Create and remove dependents first',
 residual:'Leave the address list behind',premature:'Remove the address list first',
 'policy-first':'Remove the policy before the listener',late:'Declare the address list last',
 'missing-policy':'Reference a missing firewall policy','missing-list':'Reference a missing rule list',
 'missing-address':'Reference a missing address list',drop:'Use the drop action',decisive:'Use accept-decisively'
};
const examples=aclVectors().map(({id,commands})=>{
 const [group,...rest]=id.split('-'),key=rest.join('-');
 const label=key==='missing'?labels[group==='list'?'missing-address':'missing-list']:labels[key];
 if(!groups[group]||!label)throw Error('Unknown AFM transaction.');
 return {id,group,label,text:commands.join('\n'),cleanup:commands.some(c=>c.startsWith('delete '))};
});
const scopeLabels={
 'isolated-address':'Address list only','isolated-rule':'Rule list without a source restriction',
 'literal-rule':'Rule list with a single source','literal-policy':'Inline policy rule with a single source',
 'literal-linked':'Policy with a linked rule list','literal-missing':'Policy with a missing rule list',
 'literal-enforced':'Enforced policy using a rule list','literal-staged':'Staged policy using a rule list',
 'direct-enforced':'Enforced policy with an inline rule','direct-staged':'Staged policy with an inline rule',
 'absent-enforced':'Missing enforced policy','absent-staged':'Missing staged policy'
};
for(const {id,commands} of aclControlVectors()){
 if(!scopeLabels[id])throw Error('Unknown AFM comparison.');
 examples.push({id,group:'scope',label:scopeLabels[id],text:commands.join('\n'),cleanup:false});
}

export function mountAclBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div'),guide=el('p'),preview=el('details'),code=el('pre');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vAcl'+key;
  label.append(select);
  settings.append(label);
  return select;
 }
 const group=field('Group','Transaction scope'),choice=field('Case','Batch');
 for(const [key,[title]] of Object.entries(groups))group.add(new Option(title,key));
 guide.setAttribute('role','status');
 code.id='vAclPreview';
 preview.append(el('summary','Preview TMSH commands'),code);
 const button=el('button','Verify this transaction offline'),error=el('p');
 button.id='vAclGenerate';
 button.type='button';
 error.setAttribute('role','alert');
 root.replaceChildren(
  el('p','Load a fixed TMSH batch for offline review. Studio shows recorded validation-only results when both lab VEs have a matching result. Configuration merges have separate checks.'),
  settings,guide,preview,button,error);
 const current=()=>examples.find(row=>row.id===choice.value);
 function render(){
  const row=current();
  guide.textContent=groups[row.group][1]+' '+(row.cleanup?
   'Creation and cleanup share a transaction. This cannot verify a separate rollback.':
   'This batch checks forward commands only.')+' The preview stays separate until you verify this transaction.';
  code.textContent=row.text;
  error.textContent='';
 }
 function populate(){
  choice.replaceChildren(...examples.filter(row=>row.group===group.value).map(row=>new Option(row.label,row.id)));
  if(group.value!=='scope')choice.value=group.value+'-forward';
  render();
 }
 group.onchange=()=>{pending();populate()};
 choice.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  button.disabled=true;
  try{await apply(current().text)}
  catch{error.textContent='Unable to check this batch. Review the proposed commands and retry.'}
  finally{button.disabled=false}
 };
 populate();
}

// Prepare a separate merge only when both profile lookups confirm the same
// declaration. This lookup does not annotate or change the transaction.
export async function aclMergePanel(text){
 const {aclMergeComparison}=await import('./rc91-acl-comparison.mjs');
 const profiles=['asm,ltm','apm,ltm'];
 const rows=await Promise.all(profiles.map(profile=>aclMergeComparison(text,profile)));
 if(!rows[0]||!rows[1]||rows[0].id!==rows[1].id||rows[0].text!==rows[1].text)return null;
 return function mount(root,{current,apply}){
  const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
  const panel=el('details'),summary=el('summary','Compare a separate configuration merge');
  panel.id='vAclComparison';
  const label=el('label','Modeled lab profile'),profile=el('select');
  profile.id='vAclMergeProfile';
  for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
  label.append(profile);
  const advice=el('p'),preview=el('pre',rows[0].text),button=el('button','Switch to merge and verify offline');
  const notice=el('p');
  preview.id='vAclMergeText';
  button.id='vAclMergeRun';
  button.type='button';
  notice.setAttribute('role','alert');
  panel.append(summary,
   el('p','Both VEs accepted this different declaration for configuration validation only. It is not equivalent to the TMSH batch. The original transaction remains blocked.'),
   label,advice,preview,button,notice);
  root.append(panel);
  const selected=()=>rows[profiles.indexOf(profile.value)];
  profile.onchange=()=>{advice.textContent=selected().advice};
  profile.onchange();
  button.onclick=async()=>{
   if(button.disabled)return;
   const key=profile.value,row=selected();
   const valid=()=>panel.isConnected&&current()&&profile.value===key&&row&&preview.textContent===row.text;
   button.disabled=profile.disabled=true;
   try{
    if(!valid())throw Error();
    const confirmed=await aclMergeComparison(text,key);
    if(!valid()||confirmed?.id!==row.id||confirmed.text!==row.text||confirmed.advice!==row.advice)throw Error();
    if(!confirm('Switch to the '+key.toUpperCase().replace(',',' + ')+' lab profile and verify this different merge offline? The original TMSH stays in its editor. No device will change.'))return;
    if(!valid())throw Error();
    await apply(key,modeledBaseline(key),confirmed.text);
   }catch{
    notice.textContent='The inputs or lab evidence changed. Keep the original transaction blocked and verify it again.';
   }finally{button.disabled=profile.disabled=false}
  };
 };
}
