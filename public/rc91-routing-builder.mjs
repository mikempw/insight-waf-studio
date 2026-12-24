import {routingExamples} from './rc91-routing-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={
 path:'Request path',host:'Host name',both:'Host and path',match:'Comparison operators',
 order:'Rule order',fields:'Condition fields',rule:'Forwarding actions and rule structure'
};
const request=Object.freeze({hostname:'shop.example.invalid',uri:'/shop/cart',destination:'198.51.100.96',port:80});
const examples=routingExamples().map(({text,id})=>{
 const [group,...variant]=id.split('-');
 const label=variant.join(' ').replace(/^./,ch=>ch.toUpperCase()).replace(/\b(http|udp|uri)\b/g,v=>v.toUpperCase());
 return Object.freeze({id,text,group,label,request});
});
const byText=new Map(examples.map(row=>[row.text,row]));
export function routeForText(text){
 return byText.get(text)??null;
}
export function routingDraft(id,profile){
 const example=examples.find(row=>row.id===id);
 if(!example||!profiles.includes(profile))throw Error('Select a routing example and modeled profile.');
 return Object.freeze({...example,profile,base:modeledBaseline(profile),deploymentEnabled:false});
}

export function mountRoutingBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div');
 settings.className='stackSettings';
 function field(container,id,label){
  const wrapper=el('label',label),control=el('select');
  control.id='vRouting'+id;
  wrapper.append(control);
  container.append(wrapper);
  return control;
 }
 const profile=field(settings,'Profile','Modeled profile');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 const group=field(settings,'Group','Compare');
 for(const [key,title] of Object.entries(groups))group.add(new Option(title,key));
 const selector=el('div'),choice=field(selector,'Case','Rule example');
 const info=el('p');
 info.setAttribute('role','status');
 const preview=el('details'),source=el('pre');
 preview.append(el('summary','Preview pools, policy and virtual server'),source);
 const button=el('button','Verify HTTP routing offline');
 button.type='button';
 button.id='vRoutingGenerate';
 const error=el('p');
 error.setAttribute('role','alert');
 root.replaceChildren(el('p','Test how a policy directs a request to the shop or main pool. Some examples deliberately contain errors.'),settings,selector,info,preview,
  el('p','After verification, open Trace a request offline for TCP to 198.51.100.96 on port 80. Compare the matched rule and selected pool with your intended route.'),button,error);
 const current=()=>routingDraft(choice.value,profile.value);
 function render(){
  const draft=current();
  info.textContent='Sample request · http://'+request.hostname+request.uri;
  source.textContent=draft.text;
  error.textContent='';
 }
 function populate(){
  choice.replaceChildren(...examples.filter(e=>e.group===group.value).map(e=>new Option(e.label,e.id)));
  if(group.value==='path')choice.value='path-standard';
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

// Only the paired index can establish acceptance of a suggested alternative.
// The user must review changes in routing behavior before using any of them.
export function routingAlternative(text){
 const row=routeForText(text);
 if(!row)return null;
 const {id,group}=row;
 const variant=id.slice(group.length+1);
 let target='path-standard';
 let advice;
 if(['host','path','both'].includes(group)){
  target=group+'-standard';
  advice={
   draft:'Remove the draft status. Confirm the intended publication state before attaching a policy.',
   'no-http':'Attach the HTTP profile on both sides so the policy can inspect the request.',
   client:'Use the HTTP profile on both sides instead of only on the client side.',
   server:'Use the HTTP profile on both sides instead of only on the server side.',
   'no-controls':'Declare forwarding as the policy control.',
   'wrong-controls':'Use the forwarding control for the pool action. This example does not attach a WAF policy.',
   'no-requires':'Declare HTTP as a policy requirement.',
   'wrong-requires':'Require HTTP for the request condition.',
   'missing-target':'Select the shop pool declared with this service. Confirm the intended destination.',
   'unknown-strategy':'Use the built-in first-match strategy and check rule order.',
   'no-strategy':'Choose the built-in first-match strategy.',
   udp:'Compare a TCP listener with an HTTP profile on both sides. This changes the service protocol.'
  }[variant];
 }else if(group==='order'){
  target='order-specific-first';
  advice='Give each rule a distinct nonnegative ordinal. Check that the exact cart path runs before the broader shop path.';
 }else if(group==='match'){
  const field=variant.split('-')[0];
  target={host:'host-standard',path:'path-standard',uri:'match-uri-exact'}[field];
  advice='Use an explicit '+(field==='path'?'prefix':'equality')+' comparison. Review which requests will match.';
 }else if(group==='fields'){
  if(variant==='bad-path'||variant==='hosts')target='host-standard';
  advice='Use one HTTP field with a compatible selector, one comparison and a nonempty value list. Review which requests will match.';
 }else if(group==='rule'){
  advice=variant==='reserved-name'?'Give the rule a specific name such as shop.':
   'Compare one named rule with one condition and one forward select pool action. Confirm the intended target and fallback.';
 }
 const replacement=examples.find(e=>e.id===target);
 return replacement&&target!==id&&advice?[advice,replacement.text]:null;
}
