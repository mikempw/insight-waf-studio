// Declared dependencies for fixed lab examples. The request trace and the
// pinned comparison use separate checks and never authorize a change.
import {accessExamples} from './rc91-access-examples.mjs';
import {accessfixExamples} from './rc91-accessfix-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['apm,ltm','asm,ltm'];
const services={access:'APM + HTTPS',hook:'APM + HTTPS + iRule',waf:'APM + HTTPS + WAF'};
const preferred='fix-classic';
const cases=[...accessExamples(),...accessfixExamples()];
const byId=new Map(cases.map(row=>[row.id,row]));
const byText=new Map(cases.map(row=>[row.text,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const issues={
 empty:'Empty policy. No policy items or ending are configured. Define the intended access flow.',
 detached:'The access profile is declared but not attached to this listener. Check whether APM should protect this service.',
 'wrong-ui':'The ending agent references an unknown customization group. Check the logout page configuration.',
 'wrong-agent':'The ending points to an unknown agent. Reference the declared ending agent.',
 'wrong-deny':'The fallback points to an unknown item. Check the next item in the start rule.',
 'wrong-start':'The policy references an unknown start item. Check the policy entry point.',
 'wrong-ending':'The default ending is missing. Reference the intended ending item.',
 'omit-deny':'The ending is declared outside the policy item list. Include it before relying on the fallback.',
 'missing-deny':'The referenced ending item is missing. Declare it and check the agent.',
 'missing-policy':'The access profile references a missing policy. Declare that policy or update the profile.',
 'missing-access':'The listener references a missing access profile. Bind the intended profile.',
 'wrong-log':'The profile references an unknown log setting. Check logging dependencies.',
 'no-log':'No log setting is explicitly attached. Verify the effective logging behavior.',
 'no-http':'The listener lacks an HTTP profile. Check dependencies before using HTTP features.',
 'missing-pool':'The backend pool is missing. Restore the pool referenced by the listener.',
 'missing-rule':'The referenced HTTP request iRule is missing. Restore the intended rule.',
 'missing-guard':'The referenced ASM policy is missing. Check the WAF action in the LTM policy.',
 'missing-front':'The LTM policy is missing. The ASM policy declaration alone does not attach WAF protection.'
};
export function accessForText(text){
 return byText.get(text)??null;
}
export function accessDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Select an access service and modeled profile.');
 const request=Object.freeze({source:'192.0.2.43',destination:'198.51.100.181',port:443,hostname:'shop.example.invalid',uri:'/'});
 return Object.freeze({...row,request,base:modeledBaseline(profile),profile,deploymentEnabled:false});
}
export function accessForInputs(base,text,profile){
 const row=accessForText(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 return accessDraft(row.id,profile);
}

function diagram(row){
 const panel=el('section'),cards=el('ul');
 panel.className='accessDiagram';
 panel.setAttribute('aria-label','Configured access dependencies');
 const key=row.id.slice(row.group.length+1);
 const lines=row.text.split('\n');
 const find=prefix=>lines.find(line=>line.startsWith(prefix));
 const vip=find('ltm virtual /Common/path91_vip ');
 const access=find('apm profile access '),policy=find('apm policy access-policy ');
 const start=find('apm policy policy-item /Common/path91_start ');
 const deny=find('apm policy policy-item /Common/path91_deny ');
 const agent=find('apm policy agent ending-deny ');
 const ref=(line,re)=>line?.match(re)?.[1]??'none';
 function card(label,...values){
  const box=el('li');
  box.append(el('strong',label),...values.map(v=>el('span',v)));
  cards.append(box);
 }
 panel.append(el('strong','HTTPS · path91_vip · '+row.request.destination+':'+row.request.port));
 if(issues[key]){
  const alert=el('p',issues[key]);
  alert.className='siteWarning';
  panel.append(alert);
 }
 if(agent?.includes('customization-group /Common/path91_ui ')&&
    find('apm policy customization-group /Common/path91_ui ')?.includes('source modern ')&&
    !access?.includes('customization-group /Common/path91_logout ')){
  const warning=el('p','The ending uses modern logout without separate profile customization groups. Compare standard logout or a fully customized profile.');
  warning.className='siteWarning';
  panel.append(warning);
 }
 const attached=vip.includes('/Common/path91_access ');
 const title=!access?'Missing access profile':attached?'Attached access profile':'Unattached access profile';
 const log=ref(access,/log-settings \{ \/Common\/([\w-]+)/);
 const properties=['path91_access'+(access?' → '+ref(access,/access-policy \/Common\/(\w+)/):''),
  'Explicit log setting · '+log];
 if(access?.includes('type ltm-apm '))properties.push('Profile type · ltm-apm');
 if(access?.includes('default-language en '))properties.push('Default language · en');
 if(access?.includes('customization-group /Common/path91_logout '))
  properties.push('Separate profile groups · logout, EPS, error map, framework installation and general UI');
 card(title,...properties);
 if(!policy)card('Missing access policy','path91_policy is referenced but undeclared.');
 else if(!start)card('Empty policy','No start item or default ending.');
 else card('Policy · path91_policy',
  'Start · '+ref(policy,/start-item \/Common\/(\w+)/),
  'Fallback · '+ref(start,/next-item \/Common\/(\w+)/),
  'Default ending · '+ref(policy,/default-ending \/Common\/(\w+)/),
  deny?'Ending agent · '+ref(deny,/agents \{ \/Common\/(\w+)/):'Ending item missing',
  'Logout group · '+ref(agent,/customization-group \/Common\/(\w+)/)+
  (agent?.includes('customization-group /Common/path91_ui ')?
   ' ('+ref(find('apm policy customization-group /Common/path91_ui '),/source (\w+)/)+')':''));
 panel.append(cards);
 const service=el('div');
 service.append(el('strong',find('ltm pool ')?'Backend · path91_pool → 192.0.2.181:8443':'Backend pool missing · path91_pool'));
 if(row.group==='hook')service.append(el('span','Source · 192.0.2.0/24 · '+(find('ltm rule ')?'HTTP_REQUEST iRule path91_rule declared. No rule was executed.':'Missing iRule path91_rule.')));
 if(row.group==='waf')service.append(el('span',(find('ltm policy ')?'LTM policy path91_front':'Missing path91_front')+
  ' → '+(find('asm policy ')?'ASM policy path91_guard':'Missing path91_guard')+'. Enforcement unverified.'));
 panel.append(service);
 if(row.profile==='asm,ltm')panel.append(el('p','APM is absent from this modeled profile. Check target provisioning.'));
 if(row.group==='waf'&&row.profile==='apm,ltm')panel.append(el('p','ASM is absent from this modeled profile. Check target provisioning.'));
 panel.append(el('p','These examples contain no login step. A declared Deny ending cannot prove an access decision. Authentication, session state and traffic delivery remain unverified.'));
 return panel;
}
export function accessReview(row){
 const details=el('details');
 details.id='vAccessReview';
 details.open=true;
 details.append(el('summary','Configured access dependencies'),diagram(row));
 return details;
}

async function hash(value){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
export async function accessComparison(base,text,profile){
 const row=accessForInputs(base,text,profile);
 if(!row)return null;
 const candidate=byId.get(row.group+'-'+preferred);
 if(!candidate||candidate.text===text)return null;
 const {matrixLookup}=await import('./rc88-full-lookup.mjs');
 const [original,sha256]=await Promise.all([hash(text),hash(candidate.text)]);
 // Both loaders accepted the missing logout-group reference. Offer only
 // the separately observed standard group on the same listener and path.
 const logout=row.id===row.group+'-wrong-ui';
 if(logout&&text.replace('source modern type logout','source standard type logout')
    .replace('customization-group /Common/path91_absent','customization-group /Common/path91_ui')!==candidate.text)return null;
 let strict;
 for(const modules of profiles){
  const scope={modules,version:'17.5.1.6',build:'0.0.25',baselineSha256:await hash(modeledBaseline(modules))};
  const prior=matrixLookup({...scope,proposalSha256:original});
  const alternative=matrixLookup({...scope,proposalSha256:sha256});
  if(!prior?.exact||!alternative?.exact||prior.template||alternative.template||prior.eligible||alternative.eligible||
    prior.conflict||alternative.conflict||alternative.codes.length||
    (logout?prior.native!=='ACCEPTED'||prior.strict!=='REVIEW'||prior.rollback||prior.codes.length||
      !['OPAQUE','ROLLBACK_REQUIRED'].every(c=>prior.warnings.includes(c)):
      !['INPUT_REJECTED','SYNTAX_REJECTED','MCPD_REJECTED'].includes(prior.native))||
    alternative.native!=='ACCEPTED'||!['PASS','REVIEW'].includes(alternative.strict))return null;
  if(modules===profile)strict=alternative.strict;
 }
 const key=row.id.slice(row.group.length+1);
 const change=logout?'The draft points to path91_absent. The comparison links the agent to path91_ui and changes the logout page from modern to standard. The only configured ending is still Deny.':
  key==='standard'?'This example changes only the logout customization source from modern to standard.':
  'This example uses standard logout and a single fallback to Deny. It can change other settings in the selected draft.';
 const advice=[issues[key],change,'Confirm the intended access policy before using this configuration.'].filter(Boolean).join(' ');
 return Object.freeze({advice,text:candidate.text,sha256,strict,...(logout?{logout:true}:{}),eligible:false,deploymentEnabled:false,rollbackVerified:false});
}

export function mountAccessBuilder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vAccess'+key;
  label.append(select);
  settings.append(label);
  return select;
 }
 const profile=field('Profile','Modeled profile'),group=field('Group','Service'),choice=field('Case','Access configuration');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 for(const [key,title] of Object.entries(services))group.add(new Option(title,key));
 const preview=el('details'),code=el('pre'),map=el('div'),error=el('p'),guide=el('p');
 map.id='vAccessMap';
 code.id='vAccessPreview';
 guide.setAttribute('role','status');
 preview.append(el('summary','Preview configuration'),code);
 const button=el('button','Verify access service offline');
 button.type='button';
 button.id='vAccessGenerate';
 error.setAttribute('role','alert');
 root.replaceChildren(el('p','Follow the listener to the access profile, policy and ending agent. Some examples contain deliberate errors.'),
  settings,guide,map,preview,button,error);
 const current=()=>accessDraft(choice.value,profile.value);
 function render(){
  const row=current();
  map.replaceChildren(diagram(row));
  code.textContent=row.text;
  error.textContent=guide.textContent='';
 }
 function populate(){
  const variant=choice.value.split('-').slice(1).join('-')||preferred;
  choice.replaceChildren();
  for(const fix of [false,true]){
   const section=el('optgroup');
   section.label=fix?'Profile and customization settings':'Policy dependencies';
   for(const row of cases)
    if(row.group===group.value&&row.id.includes('-fix-')===fix)
     section.append(new Option(row.id.endsWith('-standard')?'Original Deny policy with modern logout':row.label,row.id));
   choice.append(section);
  }
  const selected=group.value+'-'+variant;
  choice.value=byId.has(selected)?selected:group.value+'-'+preferred;
  render();
  if(choice.value!==selected)guide.textContent='No matching example for this service. The preview shows the Deny policy with standard logout.';
 }
 group.onchange=()=>{pending();populate()};
 choice.onchange=profile.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const row=current();
  button.disabled=true;
  try{await apply(row.profile,row.base,row.text)}
  catch{error.textContent='Unable to check this access service. Review the draft and retry.'}
  finally{button.disabled=false}
 };
 populate();
}
