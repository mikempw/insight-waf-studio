// Fixed SNAT examples. Only the independent verifier can attach a result.
import {modeledBaseline} from './merge-generator.mjs';
import {snatExamples} from './rc91-snat-examples.mjs';
import {translationsExamples} from './rc91-translations-examples.mjs';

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
 const guide=el('div'),preview=el('details'),source=el('pre');
 guide.setAttribute('role','status');
 source.id='vSnatPreview';
 preview.append(el('summary','Preview translation and service configuration'),source);
 const button=el('button','Verify SNAT offline'),error=el('p');
 button.id='vSnatGenerate';
 button.type='button';
 error.setAttribute('role','alert');
 root.replaceChildren(
  el('p','Compare a SNAT pool, Automap and no translation on the same virtual server. HTTP and HTTPS also include named translations. Some examples contain deliberate errors.'),
  settings,variant,guide,preview,
  el('p','After verification, open Trace a request offline to inspect the configuration. This cannot verify the live source address or whether replies reach the client.'),
  button,error);
 const current=()=>snatDraft(choice.value,profile.value);
 function render(){
  const {id,text,group,request:q,profile}=current();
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
  if(['waf','combined'].includes(group)&&!profile.includes('asm'))
   guide.append(el('p','This profile does not list ASM. Check provisioning on the target.'));
  if(['access','combined'].includes(group)&&!profile.includes('apm'))
   guide.append(el('p','This profile does not list APM. Check provisioning on the target.'));
  source.textContent=text;
  error.textContent='';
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
  render();
  if(choice.value!==requested)guide.append(el('p','This service has no matching translation example. The preview shows its standard two-address pool.'));
 }
 group.onchange=()=>{pending();populate()};
 profile.onchange=choice.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const draft=current();
  button.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text)}
  catch{error.textContent='Unable to check this SNAT example. Review the draft and retry.'}
  finally{button.disabled=false}
 };
 populate();
}
