import {orderVectors} from './rc91-profile-orders.mjs';
import {boundRecovery} from './rollback-evidence.mjs';
import {tmshForecast} from './rc91-tmsh.mjs';

// Match one complete stock settings list, without interpreting or rewriting
// arbitrary TMSH. Preserve every byte outside that list, including line ends.
const field=command=>command.match(/ profiles add (\{ .+? \}) source-address-translation \{ type automap \}$/)?.[1];
const choices=new Map(orderVectors.map(row=>[field(row.commands[2]),row]));
const explicit=new Map(orderVectors.filter(r=>r.form==='all').map(r=>[r.order,field(r.commands[2])]));

export async function profileFix(tx,base,proposal,inspect){
 try{
  if(tx?.status!=='FAIL'||tx.forward_status!=='FAIL'||tx.change_report?.decision!=='BLOCK'||
     tx.target_version!=='17.5.1.6'||tx.steps?.length!==3||tx.rollback_gate?.verified!==false||
     typeof proposal!=='string'||proposal.length>4096)return null;
  const lines=proposal.replace(/\r?\n$/,'').split(/\r?\n/);
  if(lines.length!==3||!['node','pool','virtual'].every((kind,i)=>lines[i].startsWith('create ltm '+kind+' /Common/')))return null;
  const candidate=tx.findings.filter(f=>f.source==='candidate');
  if(!candidate.length||!candidate.every(f=>f.line===3&&f.object===tx.steps[2].object&&f.level==='FAIL'&&
    ['TLS_TRANSPORT_CONTEXT','SSL_CONTEXT'].includes(f.code)))return null;
  const old=field(lines[2]),row=choices.get(old);
  if(!row||row.form==='all'||proposal.indexOf(old)!==proposal.lastIndexOf(old))return null;
  if(await tmshForecast(tx,base,proposal,inspect)!=='REJECTION_RISK')return null;
  const replacement=explicit.get(row.order),text=proposal.replace(old,replacement);
  const reviewed=await inspect(base,text);
  if(reviewed.status!=='PASS'||reviewed.findings.length||!await boundRecovery(reviewed,base,text)||
     await tmshForecast(reviewed,base,text,inspect)!=='ACCEPTANCE_POSSIBLE')return null;
  return Object.freeze({text,old,replacement,recorded:false,deploymentEnabled:false});
 }catch{return null}
}

export function offerProfileFix(root,fix,{current,apply}){
 const node=(tag,text)=>Object.assign(document.createElement(tag),{textContent:text});
 const section=document.createElement('section');
 section.id='vProfileFix';
 const button=node('button','Use explicit settings and verify again');
 button.type='button';
 const message=node('p','This alternative passed the offline checks and restored the modeled baseline. No appliance result applies to this comparison.');
 message.setAttribute('role','status');
 button.onclick=async()=>{
  if(button.disabled)return;
  const stale=()=>{button.disabled=true;message.textContent='The draft changed. Verify it again.'};
  if(!current())return stale();
  if(!confirm('Replace the profile settings in the draft and verify the complete change offline?'))return;
  if(!current())return stale();
  button.disabled=true;
  try{await apply(fix.text)}
  finally{button.disabled=false}
 };
 section.append(node('strong','Keep the profile order and set each context'),
  node('p','Only the profile settings will change. Review which side processes each profile.'),
  node('strong','Current profiles'),node('pre',fix.old),
  node('strong','Proposed profiles'),node('pre',fix.replacement),message,button);
 root.append(section);
}
