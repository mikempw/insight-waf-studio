// Fixed offline configuration examples. A profile attachment does not
// identify a session or predict a pool member.
import {modeledBaseline} from './merge-generator.mjs';
import {persistenceExamples} from './rc91-persistence-examples.mjs';
import {derivedExamples} from './rc91-derived-examples.mjs';
import {sourceMaskDraft,maskOptions} from './rc91-sourcemask-builder.mjs';
import {cookieDraft,cookieOptions,cookieGuide} from './rc91-cookieprofile-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={
 http:'HTTP',tcp:'TCP without HTTP',https:'HTTPS',
 waf:'HTTPS with WAF',access:'HTTPS with access policy',combined:'HTTPS with WAF and access policy'
};
const builtins=persistenceExamples();
const examples=[...builtins,...derivedExamples()].map((row,i)=>{
 const port=['http','tcp'].includes(row.group)?80:443;
 if(!groups[row.group]||!row.label||!row.text.includes(' destination /Common/198.51.100.99:'+port+' '))
  throw Error('Incomplete persistence example.');
 const request=Object.freeze({source:'192.0.2.17',destination:'198.51.100.99',port,
  hostname:'shop.example.invalid',uri:'/shop'});
 return Object.freeze({...row,request,derived:i>=builtins.length});
});
const byText=new Map(examples.map(row=>[row.text,row]));
const byId=new Map(examples.map(row=>[row.id,row]));
export function persistenceForText(text){
 return byText.get(text)??null;
}
export function persistenceDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Select a persistence example and modeled profile.');
 return Object.freeze({...row,profile,base:modeledBaseline(profile),deploymentEnabled:false});
}

export function mountPersistenceBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div'),variant=el('div');
 settings.className='stackSettings';
 function field(container,key,title){
  const label=el('label',title),select=el('select');
  select.id='vPersistence'+key;
  label.append(select);
  container.append(label);
  return select;
 }
 const profile=field(settings,'Profile','Modeled profile');
 for(const name of profiles)profile.add(new Option(name.toUpperCase().replace(',',' + '),name));
 const mode=field(settings,'Mode','Compare');
 mode.add(new Option('Profile attachments','profiles'));
 mode.add(new Option('First and returning requests with cookies','cookie'));
 mode.add(new Option('Two clients and a source mask','mask'));
 const group=field(settings,'Group','Service');
 const choice=field(variant,'Case','Persistence configuration');
 const guide=el('div'),preview=el('details'),source=el('pre');
 guide.setAttribute('role','status');
 source.id='vPersistencePreview';
 preview.append(el('summary','Preview profiles, pool and virtual server'),source);
 const button=el('button','Verify persistence offline'),error=el('p');
 button.id='vPersistenceGenerate';
 button.type='button';
 error.setAttribute('role','alert');
 root.replaceChildren(
  el('p','Compare cookie and source address persistence on a two-member pool. HTTP and TCP also include profiles that inherit settings from a parent. Some examples contain deliberate errors.'),
  settings,variant,guide,preview,
  el('p','After verification, open Trace a request offline to inspect the configured profiles. The trace cannot verify whether a returning client reaches the same pool member. No client cookie is needed.'),
  button,error);
 const custom={
  mask:{draft:sourceMaskDraft,options:maskOptions,initial:'subnet'},
  cookie:{draft:cookieDraft,options:cookieOptions,initial:'insert'}
 };
 const current=()=>(custom[mode.value]?.draft??persistenceDraft)(choice.value,profile.value);
 function render(){
  const {id,text,group,request:q,profile,second}=current();
  guide.replaceChildren(el('p','Sample client · '+q.source+' to TCP '+q.destination+':'+q.port));
  if(second){
   guide.replaceChildren(el('p','Compare '+q.source+' and '+second+' on '+q.destination+':'+q.port+'.'),
    el('p','A /32 mask keeps each IPv4 address separate. A /24 groups clients that share the first three octets. Try both in the request trace. A shared key cannot prove a shared backend.'));
  }
  if(mode.value==='cookie')guide.append(cookieGuide(text));
  else if(id.endsWith('-same-name')||id.endsWith('-duplicate')){
   const reason=id.endsWith('-same-name')?'Two persistence types share one profile name.':'The cookie profile appears twice.';
   guide.append(el('p',reason+' Profile selection is ambiguous. Check the effective attachment even if validation succeeds.'));
  }
  const missing=[];
  if(['waf','combined'].includes(group)&&!profile.includes('asm'))missing.push('ASM');
  if(['access','combined'].includes(group)&&!profile.includes('apm'))missing.push('APM');
  if(missing.length)guide.append(el('p','This profile does not list '+missing.join(' or ')+'. Check provisioning on the target.'));
  source.textContent=text;
  error.textContent='';
 }
 function populate(reset=false){
  const key=reset?'':choice.value.slice(choice.value.indexOf('-')+1);
  const active=custom[mode.value];
  if(active){
   choice.replaceChildren(...active.options(group.value).map(row=>new Option(row.label,row.id)));
   const id=group.value+'-'+key;
   choice.value=[...choice.options].some(option=>option.value===id)?id:group.value+'-'+active.initial;
   render();
   return;
  }
  const rows=examples.filter(row=>row.group===group.value);
  choice.replaceChildren();
  for(const derived of [false,true]){
   const matches=rows.filter(row=>row.derived===derived);
   if(!matches.length)continue;
   const category=el('optgroup');
   category.label=derived?'Derived profiles':'Built-in profiles';
   category.append(...matches.map(row=>new Option(row.label,row.id)));
   choice.append(category);
  }
  const id=group.value+'-'+(key||'cookie');
  choice.value=byId.has(id)?id:group.value+'-plain';
  render();
  if(choice.value!==id)guide.append(el('p','This service has no matching derived example. The preview now shows no persistence.'));
 }
 function services(){
  const previous=group.value;
  group.replaceChildren();
  for(const [key,title] of Object.entries(groups)){
   if(custom[mode.value]&&!custom[mode.value].options(key).length)continue;
   group.add(new Option(title,key));
  }
  if([...group.options].some(option=>option.value===previous))group.value=previous;
  populate(true);
 }
 mode.onchange=()=>{pending();services()};
 group.onchange=()=>{pending();populate()};
 profile.onchange=choice.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const draft=current();
  button.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text)}
  catch{error.textContent='Unable to check this persistence example. Review the draft and retry.'}
  finally{button.disabled=false}
 };
 services();
}
