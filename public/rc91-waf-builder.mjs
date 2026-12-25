// Static merge examples only. The independent verifier owns every verdict.
import {modeledBaseline} from './merge-generator.mjs';
import {wafExamples} from './rc91-waf-examples.mjs';
import {guardExamples} from './rc91-guard-examples.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={
 combined:['WAF and routing in one rule','One LTM policy combines a WAF action and a pool action.'],
 separate:['Separate WAF and routing policies','Two LTM policies control WAF selection and pool routing independently.'],
 conditional:['Conditional WAF selection','A condition controls the WAF action. The listener supplies the default pool.'],
 global:['Unconditional WAF selection','The WAF rule has no request condition. The listener supplies the default pool.']
};
const labels={
 standard:'Standard HTTP',https:'HTTPS with client SSL',transparent:'Blocking mode off',inactive:'Inactive ASM policy',
 'missing-policy':'Missing ASM policy','missing-attachment':'Missing LTM policy attachment',disable:'Disable WAF in the rule',
 'no-websecurity':'No websecurity profile','https-no-websecurity':'HTTPS without websecurity',
 'no-http':'No HTTP profile','https-no-http':'HTTPS without HTTP profile','no-filters':'No HTTP or websecurity profile',
 'no-asm-control':'Omit ASM control','requires-tcp':'Require TCP instead of HTTP',draft:'Draft LTM policy',
 unattached:'Leave WAF policy unattached','late-declaration':'Declare ASM policy after its reference',
 'best-match':'Best match strategy','all-match':'All match strategy','conflicting-actions':'Conflicting ASM actions',
 'by-host':'Match the hostname','default-enable':'Enable WAF for the shop and all other paths','default-disable':'Disable WAF on fallback',
 'except-shop':'Disable WAF for the shop only','missing-pool':'Missing shop pool',
 'https-missing-pool':'HTTPS with missing shop pool','forward-first':'Forwarding action first',
 'no-forwarding-control':'Omit forwarding control','reverse-attachments':'Reverse policy attachments',
 'empty-conditions':'Empty conditions',tie:'Same ordinal for both rules','fallback-first':'Fallback before the shop rule',
 gap:'Gap between rule ordinals','second-condition':'Second path condition instead of fallback',
 'pool-only':'Pool action only','pool-and-waf':'Both pool and WAF actions'
};
const examples=[...wafExamples(),...guardExamples()].map(({id,text})=>{
 const [group,...variant]=id.split('-');
 const guarded=variant[0]==='guard',key=variant.slice(guarded?1:0).join('-');
 let label=group!=='global'&&key==='standard'?'HTTP without a fallback':labels[key];
 const endpoint=text.match(/ destination \/Common\/(198\.51\.100\.97):(80|443) /);
 if(!label||!groups[group]||!endpoint)throw Error('Incomplete WAF example.');
 if(guarded&&key!=='second-condition')label='With fallback · '+label;
 const request=Object.freeze({hostname:'shop.example.invalid',uri:'/shop/cart',destination:endpoint[1],port:Number(endpoint[2])});
 return Object.freeze({id,text,group,label,request,guarded,key});
});
const byText=new Map(examples.map(row=>[row.text,row]));
export function wafForText(text){
 return byText.get(text)??null;
}
export function wafDraft(id,profile){
 const row=examples.find(r=>r.id===id);
 if(!row||!profiles.includes(profile))throw Error('Select a WAF example and modeled profile.');
 return Object.freeze({...row,profile,base:modeledBaseline(profile),deploymentEnabled:false});
}

export function mountWafBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div');
 settings.className='stackSettings';
 function field(container,key,title){
  const label=el('label',title),select=el('select');
  select.id='vWaf'+key;
  label.append(select);
  container.append(label);
  return select;
 }
 const profile=field(settings,'Profile','Modeled profile');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 const group=field(settings,'Group','Policy layout');
 for(const [key,[title]] of Object.entries(groups))group.add(new Option(title,key));
 const selector=el('div'),choice=field(selector,'Case','Example');
 const guide=el('div'),preview=el('details'),source=el('pre');
 guide.setAttribute('role','status');
 source.id='vWafPreview';
 preview.append(el('summary','Preview policies, pools and virtual server'),source);
 const button=el('button','Verify WAF and routing offline');
 button.type='button';
 button.id='vWafGenerate';
 const error=el('p');
 error.setAttribute('role','alert');
 root.replaceChildren(
  el('p','Compare which ASM policy and pool the LTM rules reference. These examples leave your separate WAF JSON draft unchanged. Some contain deliberate errors.'),
  settings,selector,guide,preview,
  el('p','After verification, open Trace a request offline. Policy selection does not verify enforcement or predict whether a request will be allowed or blocked.'),
  button,error);
 const current=()=>wafDraft(choice.value,profile.value);
 function render(){
  const {text,group:layout,request:q,guarded,key}=current();
  const hint=group.value==='global'?'Compare the policy settings with the trace.':
   choice.value.endsWith('-by-host')?'Change the hostname to store.example.invalid and trace again.':
   'Change the URI to /other and trace again.';
  guide.replaceChildren(el('p',groups[group.value][1]),
   el('p','Sample request · '+q.hostname+q.uri+' · TCP '+q.destination+':'+q.port+'. '+hint));
  if(layout!=='global'){
   const fallback={
    'default-disable':'The fallback disables WAF for other paths. Check the scope of this exception.',
    'pool-only':'The fallback chooses a pool without specifying a WAF action.',
    'second-condition':'Both rules have a condition. Check whether ASM requires an unconditional rule.',
    'fallback-first':'The unconditional rule comes first and may prevent the shop rule from running.',
    tie:'Check rule order. Both rules use the same ordinal.'
   }[key]??(guarded||key==='default-enable'||key==='except-shop'?
    'The fallback rule includes an ASM enable action. Check which rule matches the sample request.':
    'No fallback is defined for this conditional ASM rule. Compare with an example that covers other paths.');
   guide.append(el('p',fallback));
  }
  if(profile.value==='apm,ltm')guide.append(el('p',
   'APM + LTM omits ASM. You can check the configuration and trace a request, but deployment stays blocked even if the model can undo the change. '+
   'Choose ASM + LTM to compare the same draft with ASM provisioned in the model. Check provisioning and policy visibility on the target before use.'));
  source.textContent=text;
  error.textContent='';
 }
 function populate(){
  const rows=examples.filter(r=>r.group===group.value);
  choice.replaceChildren();
  for(const guarded of [false,true]){
   const options=rows.filter(r=>r.guarded===guarded).map(r=>new Option(r.label,r.id));
   if(!options.length)continue;
   const section=el('optgroup');
   section.label=guarded?'Fallback variations':'Service examples';
   section.append(...options);
   choice.append(section);
  }
  choice.value=group.value+(group.value==='global'?'-standard':'-default-enable');
  render();
 }
 group.onchange=()=>{pending();populate()};
 profile.onchange=choice.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const draft=current();
  button.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text)}
  catch{error.textContent='Unable to verify this WAF example. Check the draft and try again.'}
  finally{button.disabled=false}
 };
 populate();
}
