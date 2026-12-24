import {weightExamples} from './rc91-weight-examples.mjs';
import {priorityExamples} from './rc91-priority-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={
 minimum:'Minimum active members',groups:'Priority groups',status:'Disable members or nodes',
 session:'Member session and state',ratio:'Ratio',limit:'Connection limit',
 method:'Load balancing',weights:'Weighted connection limits',monitor:'Health monitors',down:'Service down action'
};
function describe(id){
 const weighted=id.match(/^(member|node)-((?:set-|only-|value-).+|mixed|both)$/);
 if(weighted){
  const [,level,variant]=weighted;
  const scope=level==='node'?'Node':'Member';
  let setting;
  if(variant.startsWith('set-'))setting='Limit 100 on '+variant.slice(4).toUpperCase().split('').join(', ');
  else if(variant.startsWith('value-'))setting='A = '+variant.slice(6)+', B and C = 100';
  else if(variant==='both')setting='All nodes and members';
  else if(variant==='mixed')setting='A and B only, C on the other level';
  else setting='Only on '+variant.slice(5)+'s';
  return ['weights',scope+' mode · '+setting];
 }
 for(const [prefix,group,title] of [
  ['minimum-','minimum','Minimum'],['priority-','groups','Priority for A'],
  ['ratio-','ratio','Ratio for A'],['connection-limit-','limit','Limit for A'],
  ['method-','method','Mode'],['monitor-','monitor','Monitor'],['down-','down','Action']
 ])if(id.startsWith(prefix))return [group,title+' · '+id.slice(prefix.length)];
 const match=id.match(/^member-((?:user|monitor)-(?:enabled|disabled)|invalid|default)-(.+)$/);
 if(match)return ['session','Session '+match[1]+' · State '+match[2]];
 const [key,variant]=id.split('-');
 const scope={parent:'Node A',top:'Members A and B',all:'All members',partial:'Member A, minimum 2',override:'Node A with member enabled'}[key];
 if(scope)return ['status',scope+' · '+{disabled:'Session disabled',down:'Forced down',forced:'Disabled and forced down'}[variant]];
 const set={descending:'15 / 10 / 5',mixed:'10 / omitted / 0',zero:'0 / 0 / 0',default:'All omitted'}[key];
 return ['groups',set+' · Minimum '+variant];
}
const examples=[...priorityExamples(),...weightExamples()].map(({text,id})=>{
 const [group,label]=describe(id);
 return Object.freeze({id,text,group,label});
});
const byText=new Map(examples.map(row=>[row.text,row]));
export function tierDraftForText(text){
 return byText.get(text)??null;
}
export function tierDraft(id,profile){
 const example=examples.find(row=>row.id===id);
 if(!example||!profiles.includes(profile))throw Error('Select a pool example and modeled profile.');
 return Object.freeze({...example,profile,base:modeledBaseline(profile),deploymentEnabled:false});
}

export function mountTierBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div');
 settings.className='stackSettings';
 function field(container,id,label){
  const wrapper=el('label',label),control=el('select');
  control.id='vTier'+id;
  wrapper.append(control);
  container.append(wrapper);
  return control;
 }
 const profile=field(settings,'Profile','Modeled profile');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 const group=field(settings,'Group','Compare');
 for(const [key,title] of Object.entries(groups))group.add(new Option(title,key));
 const selector=el('div'),choice=field(selector,'Case','Pool configuration');
 const info=el('p');
 info.setAttribute('role','status');
 const preview=el('details'),source=el('pre');
 preview.append(el('summary','Preview nodes, pool and HTTP virtual server'),source);
 const button=el('button','Verify pool offline');
 button.type='button';
 button.id='vTierGenerate';
 const error=el('p');
 error.setAttribute('role','alert');
 root.replaceChildren(el('p','Compare three members on port 8080. Some examples deliberately use invalid settings.'),settings,selector,info,preview,
  el('p','After verification, open Trace a request offline for TCP to 198.51.100.95 on port 80. Check which members could serve a new connection if healthy.'),button,error);
 const current=()=>tierDraft(choice.value,profile.value);
 function render(){
  const draft=current();
  const pool=draft.text.split('\n')[3];
  const levels=Array.from(pool.matchAll(/address [\d.]+(?: priority-group (-?\d+))?/g),m=>m[1]??'omitted');
  info.textContent='Priority A / B / C · '+levels.join(' / ')+' · Minimum active members · '+(pool.match(/min-active-members (-?\d+)/)?.[1]??'omitted');
  source.textContent=draft.text;
  error.textContent='';
 }
 function populate(){
  choice.replaceChildren(...examples.filter(e=>e.group===group.value).map(e=>new Option(e.label,e.id)));
  if(group.value==='minimum')choice.value='minimum-1';
  render();
 }
 group.onchange=()=>{pending();populate()};
 profile.onchange=choice.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const draft=current();
  button.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text)}
  catch{error.textContent='Unable to verify the example. Check the selected inputs and retry.'}
  finally{button.disabled=false}
 };
 populate();
}

// Suggestions here are only candidates. Both original rejections and both
// accepted controls must still resolve to the exact profile-specific records.
export function tierAlternative(text){
 const row=tierDraftForText(text);
 if(!row)return null;
 const {group,id}=row;
 const weighted=group==='weights'?id.split('-')[0]:id.startsWith('method-weighted-')?id.split('-').at(-1):null;
 const choices={
  minimum:['minimum-1','Use an attainable minimum of one for this three-member example.'],
  groups:['priority-1','Assign A a nonnegative priority group. This can change which members serve traffic.'],
  ratio:['ratio-1','Use a ratio of one for A and review the intended distribution.'],
  limit:['connection-limit-255','Use a positive connection limit on A sized for the application. This example uses 255.'],
  session:['minimum-1','Remove the explicit session and state overrides on A. Check health and administrative intent before using the defaults.'],
  status:['minimum-1','Compare the same pool without forced node or member state. This may return disabled members to service.'],
  monitor:['monitor-one','Require one of the HTTP and TCP monitors. Review the health policy before changing the threshold.'],
  method:['method-round-robin','Compare the same service using round robin. Verify that this scheduling method meets your needs.'],
  down:['down-none','Use the supported none action. Check the effect on established connections.']
 };
 const [target,advice]=weighted?[weighted+'-set-abc','Keep the weighted method and set a positive limit on every '+weighted+'. This example uses 100 and omits limits on the other level.']:
  choices[group]??[];
 const replacement=examples.find(e=>e.id===target);
 return replacement&&target!==id?[advice,replacement.text]:null;
}
