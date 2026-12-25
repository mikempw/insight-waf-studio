// Only the independent verifier can attach a result. Customization never
// adds a declaration to the exact example lookup.
import {modeledBaseline} from './merge-generator.mjs';
import {snatExamples} from './rc91-snat-examples.mjs';
import {translationsExamples} from './rc91-translations-examples.mjs';
import {snatAlternative} from './rc91-snat-alternatives.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={
 http:'HTTP',tcp:'TCP without HTTP',https:'HTTPS',
 waf:'HTTPS with WAF',access:'HTTPS with access policy',combined:'HTTPS with WAF and access policy'
};
const ordinary=snatExamples();
const examples=[...ordinary,...translationsExamples()].map((row,i)=>{
 const port=['http','tcp'].includes(row.group)?80:443;
 if(!groups[row.group]||!row.label||!row.text.includes(' destination /Common/198.51.100.100:'+port+' '))
  throw Error('Incomplete SNAT example.');
 const request=Object.freeze({source:'192.0.2.17',destination:'198.51.100.100',port,
  hostname:'shop.example.invalid',uri:'/shop'});
 return Object.freeze({...row,request,named:i>=ordinary.length});
});
const byText=new Map(examples.map(row=>[row.text,row]));
const byId=new Map(examples.map(row=>[row.id,row]));
export function snatForText(text){
 return byText.get(text)??null;
}
export function snatDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Select a translation example and modeled profile.');
 return Object.freeze({...row,profile,base:modeledBaseline(profile),deploymentEnabled:false});
}

function customize(draft,fields){
 const {Prefix,First,Second,Vip,Port,BackendPort}=fields;
 function invalid(field,message){
  throw Object.assign(Error(message),{field});
 }
 if(!/^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(Prefix))
  invalid('Prefix','Start with a letter and use up to 40 letters, digits or underscores.');
 const used=new Set();
 for(const key of ['Vip','First','Second']){
  const address=fields[key],parts=address.split('.'),first=Number(parts[0]);
  if(parts.length!==4||parts.some(n=>!/^(0|[1-9]\d{0,2})$/.test(n)||Number(n)>255)||
     first===0||first===127||first>=224)
   invalid(key,'Enter a unicast IPv4 address without leading zeros. Loopback is unavailable.');
  if(used.has(address))invalid(key,'Use distinct addresses for the listener and both nodes.');
  if(draft.text.split('\n').some(line=>line.startsWith('ltm snat')&&
     line.split(/[\s/%]+/).includes(address)))
   invalid(key,'Choose an address outside the translation pool.');
  used.add(address);
 }
 for(const key of ['Port','BackendPort']){
  if(!/^[1-9]\d{0,4}$/.test(fields[key])||Number(fields[key])>65535)
   invalid(key,'Use a port from 1 to 65535 without leading zeros.');
 }
 // Replace node addresses in one pass, including inline member addresses.
 // A swap of the two example IPs must not collapse them into a single IP.
 const text=draft.text
  .replaceAll('/Common/snat91_','/Common/'+Prefix+'_')
  .replace(/192\.0\.2\.8[12](?= )/g,ip=>ip.endsWith('1')?First:Second)
  .replaceAll(':8080 {',':'+BackendPort+' {')
  .replace('destination /Common/'+draft.request.destination+':'+draft.request.port+' ',
    'destination /Common/'+Vip+':'+Port+' ');
 if(byText.has(text))invalid('Prefix','Change a field or turn off customization to check the original example.');
 const request=Object.freeze({...draft.request,destination:Vip,port:Number(Port)});
 return {text,request,group:draft.group,id:draft.id,profile:draft.profile,base:draft.base};
}

export function mountSnatBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div'),variant=el('div');
 settings.className='stackSettings';
 function field(container,key,title){
  const label=el('label',title),select=el('select');
  select.id='vSnat'+key;
  label.append(select);
  container.append(label);
  return select;
 }
 const profile=field(settings,'Profile','Modeled profile');
 for(const name of profiles)profile.add(new Option(name.toUpperCase().replace(',',' + '),name));
 const group=field(settings,'Group','Service');
 for(const [key,title] of Object.entries(groups))group.add(new Option(title,key));
 const choice=field(variant,'Case','Source address translation');
 const toggle=el('label'),custom=el('input'),editor=el('fieldset'),grid=el('div');
 toggle.className='stackToggle';
 custom.type='checkbox';
 custom.id='vSnatCustom';
 custom.setAttribute('aria-controls','vSnatFields');
 toggle.append(custom,'Customize object names and endpoints');
 editor.id='vSnatFields';
 editor.hidden=true;
 grid.className='stackSettings';
 editor.append(el('legend','Custom service'),
  el('p','The prefix applies to all generated objects. Translation settings stay as shown in the example. Custom drafts use the offline model and do not inherit recorded VE results.'),grid);
 const inputs={};
 for(const [key,title,value] of [
  ['Prefix','Object prefix','shop'],['Vip','Listener IPv4','198.51.100.100'],['Port','Listener port','80'],
  ['First','Node A IPv4','192.0.2.81'],['Second','Node B IPv4','192.0.2.82'],['BackendPort','Backend port','8080']
 ]){
  const label=el('label',title),input=el('input');
  input.id='vSnat'+key;
  input.value=value;
  input.autocomplete='off';
  input.spellcheck=false;
  if(key.endsWith('Port'))input.inputMode='numeric';
  input.setAttribute('aria-describedby','vSnatError');
  label.append(input);
  grid.append(label);
  inputs[key]=input;
 }
 const compare=el('div'),advice=el('p'),alternative=el('button');
 advice.id='vSnatAdvice';
 advice.setAttribute('role','status');
 alternative.id='vSnatAlternative';
 alternative.type='button';
 alternative.setAttribute('aria-describedby',advice.id);
 alternative.setAttribute('aria-controls','vSnatPreview');
 compare.append(advice,alternative);
 const guide=el('div'),preview=el('details'),source=el('pre');
 guide.setAttribute('role','status');
 source.id='vSnatPreview';
 preview.append(el('summary','Preview translation and service configuration'),source);
 const button=el('button','Verify SNAT offline'),error=el('p');
 button.id='vSnatGenerate';
 button.type='button';
 error.id='vSnatError';
 error.setAttribute('role','alert');
 root.replaceChildren(
  el('p','Compare a SNAT pool, Automap and no translation on the same virtual server. HTTP and HTTPS also include named translations. Some examples contain deliberate errors.'),
  settings,variant,toggle,editor,compare,error,guide,preview,
  el('p','After verification, open Trace a request offline to inspect the configuration. This cannot verify the live source address or whether replies reach the client.'),
  button);
 let portEdited=false,comparing=false;
 function current(){
  // Look up guidance for the fixed template only. Validate the replacement
  // from scratch because it can introduce new translation addresses.
  const row=byId.get(choice.value);
  const fix=custom.checked&&row&&snatAlternative(row.text);
  const target=fix&&byId.get(fix.id);
  compare.hidden=!target||target.group!==row.group||target.text!==fix.text;
  if(compare.hidden)comparing=false;
  advice.textContent=compare.hidden?'':fix.advice+(comparing?
   ' Previewing “'+target.label+'” with your endpoints. Verify it separately.':
   ' Compare “'+target.label+'” with your endpoints.')+' This is template guidance only.';
  alternative.textContent=comparing?'Return to original preview':'Preview alternative';
  button.textContent=comparing?'Verify custom alternative offline':custom.checked?'Verify custom SNAT offline':'Verify SNAT offline';
  const draft=snatDraft(comparing?target.id:choice.value,profile.value);
  if(!custom.checked)return draft;
  const fields=Object.fromEntries(Object.entries(inputs).map(([key,node])=>[key,node.value]));
  return customize(draft,fields);
 }
 function render(){
  editor.hidden=!custom.checked;
  for(const input of Object.values(inputs))input.removeAttribute('aria-invalid');
  let draft;
  try{draft=current()}
  catch(e){
   if(inputs[e.field])inputs[e.field].setAttribute('aria-invalid','true');
   error.textContent=e.message;
   source.textContent='';
   guide.replaceChildren();
   button.disabled=true;
   return;
  }
  button.disabled=false;
  const {id,text,group,request:q,profile}=draft;
  guide.replaceChildren(el('p','Sample client · '+q.source+' to TCP '+q.destination+':'+q.port));
  const key=id.slice(group.length+1);
  if(['none','omitted'].includes(key))
   guide.append(el('p','Check standalone SNAT rules and the return route before relying on the original source address.'));
  if(['pool-only','auto-pool','none-pool','duplicate','named-duplicate'].includes(key))
   guide.append(el('p','The effective translation is ambiguous. Review the mode and pool members even if validation succeeds.'));
  if(key==='named-disabled')
   guide.append(el('p','The named translation is disabled. Verify that the pool has an available address before relying on it.'));
  if(['ipv6','mixed','named-v6'].includes(key))
   guide.append(el('p','Check routing and address family compatibility for this IPv4 service.'));
  if(['pool-only','auto-pool','none-pool','duplicate','named-duplicate','named-disabled','ipv6','named-v6'].includes(key))
   guide.append(el('p','A rollback can remove these objects without making this service safe for traffic. Resolve the translation warning before deployment.'));
  if(['waf','combined'].includes(group)&&!profile.includes('asm'))
   guide.append(el('p','This profile does not list ASM. Check provisioning on the target.'));
  if(['access','combined'].includes(group)&&!profile.includes('apm'))
   guide.append(el('p','This profile does not list APM. Check provisioning on the target.'));
  source.textContent=text;
  error.textContent='';
  return draft;
 }
 function populate(){
  const key=choice.value.slice(choice.value.indexOf('-')+1)||'pool';
  const rows=examples.filter(row=>row.group===group.value);
  choice.replaceChildren();
  for(const named of [false,true]){
   const category=el('optgroup');
   category.label=named?'Explicit translation objects':'Translation mode and pool';
   const choices=rows.filter(row=>row.named===named);
   if(!choices.length)continue;
   category.append(...choices.map(row=>new Option(row.label,row.id)));
   choice.append(category);
  }
  const requested=group.value+'-'+key;
  choice.value=byId.has(requested)?requested:group.value+'-pool';
  if(!portEdited)inputs.Port.value=String(byId.get(choice.value).request.port);
  render();
  if(choice.value!==requested)guide.append(el('p','This service has no matching translation example. The preview shows its standard two-address pool.'));
 }
 group.onchange=()=>{comparing=false;pending();populate()};
 custom.onchange=profile.onchange=choice.onchange=()=>{comparing=false;pending();render()};
 alternative.onclick=()=>{
  if(compare.hidden||!custom.checked)return;
  pending();comparing=!comparing;render();preview.open=true;
 };
 for(const input of Object.values(inputs))input.oninput=()=>{
  if(input===inputs.Port)portEdited=true;
  pending();render();
 };
 button.onclick=async()=>{
  if(button.disabled)return;
  const draft=render();
  if(!draft)return;
  button.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text,custom.checked?draft.request:null)}
  catch{error.textContent='Unable to check this SNAT example. Review the draft and retry.'}
  finally{button.disabled=false}
 };
 populate();
}
