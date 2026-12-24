// Fixed declarations only. The merge verifier owns all status and evidence.
import {modeledBaseline} from './merge-generator.mjs';
import {firewallExamples} from './rc91-firewall-examples.mjs';
import {filterExamples} from './rc91-filter-examples.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={
 enforced:'Enforced AFM and LTM',
 staged:'Staged AFM and LTM',
 waf:'Enforced AFM, LTM and WAF'
};
const labels={
 standard:'Accept one client and drop the rest',https:'HTTPS with client SSL',
 'missing-policy':'Missing firewall policy','https-missing-policy':'HTTPS with missing policy',
 'late-policy':'Declare policy after the virtual server',reverse:'Put the drop rule first',
 'no-fallback':'No fallback rule',drop:'Drop one client',reject:'Reject one client',
 decisive:'Action · accept-decisive','invalid-action':'Invalid action',
 udp:'UDP rule on a TCP service',any:'Any protocol',implicit:'Omit the protocol',
 'invalid-protocol':'Invalid protocol',disabled:'Disable the client rule',enabled:'Explicitly enable the client rule',
 subnet:'Client subnet /31',noncanonical:'Subnet with host bits','two-sources':'Two client addresses',
 'bad-address':'Invalid address','bad-prefix':'Invalid prefix','source-port':'Source port 8080',
 port:'Destination port 80','port-miss':'Destination port 443 on HTTP','invalid-port':'Invalid destination port',
 destination:'Destination address and port',list:'Use a rule list','missing-list':'Missing rule list',
 'late-list':'Declare rule list after the policy','address-list':'Use an address list',
 'missing-address-list':'Missing address list',nested:'Address list inside a rule list',
 'nested-missing':'Missing nested address list','late-address-list':'Declare address list after the policy',
 'nested-subnet':'Subnet in a nested list','nested-bad-prefix':'Invalid prefix in a nested list',
 'dual-different':'Stage a different policy','dual-same':'Stage the enforced policy','dual-missing':'Missing staged policy'
};
const variants={
 ly:['accept-decisively','The action uses a hyphen and ends in “ly”.'],
 words:['accept decisively','The action uses two separate words.'],
 blocks:['Address block','The address declaration uses an empty block for each address. The rule uses a plain reference.'],
 both:['Both blocks','The address declaration and the rule reference both use empty blocks.'],
 reference:['Reference block','Only the rule reference uses an empty block.']
};
const examples=[...firewallExamples(),...filterExamples()].map(({id,text})=>{
 const [group,...parts]=id.split('-'),key=parts.join('-');
 const syntax=Object.hasOwn(variants,parts.at(-1))?parts.pop():null;
 const title=labels[parts.join('-')];
 const endpoint=text.match(/ destination \/Common\/(198\.51\.100\.98):(80|443) /);
 if(!groups[group]||!title||!endpoint)throw Error('Incomplete firewall example.');
 const label=syntax&&parts[0]==='decisive'?'Action · '+variants[syntax][0]:
  syntax?variants[syntax][0]+' · '+title:title;
 const request=Object.freeze({source:'192.0.2.8',destination:endpoint[1],port:Number(endpoint[2]),
  hostname:'shop.example.invalid',uri:'/shop/cart'});
 return Object.freeze({id,text,group,key,label,syntax,request});
});
const byText=new Map(examples.map(row=>[row.text,row]));
export function firewallForText(text){
 return byText.get(text)??null;
}
export function firewallDraft(id,profile){
 const row=examples.find(r=>r.id===id);
 if(!row||!profiles.includes(profile))throw Error('Select a firewall example and modeled profile.');
 return Object.freeze({...row,profile,base:modeledBaseline(profile),deploymentEnabled:false});
}

export function mountFirewallBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div'),example=el('div');
 settings.className='stackSettings';
 function field(container,key,title){
  const label=el('label',title),select=el('select');
  select.id='vFirewall'+key;
  label.append(select);
  container.append(label);
  return select;
 }
 const profile=field(settings,'Profile','Modeled profile');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 const group=field(settings,'Group','Policy attachment');
 for(const [key,title] of Object.entries(groups))group.add(new Option(title,key));
 const choice=field(example,'Case','Example');
 const guide=el('div'),preview=el('details'),source=el('pre');
 guide.setAttribute('role','status');
 source.id='vFirewallPreview';
 preview.append(el('summary','Preview firewall rules and service'),source);
 const button=el('button','Verify firewall and service offline');
 button.type='button';
 button.id='vFirewallGenerate';
 const error=el('p');
 error.setAttribute('role','alert');
 root.replaceChildren(
  el('p','Compare how a virtual server handles different clients. Enforced rules can stop the modeled path. Staged rules show a comparison only. Some examples contain deliberate errors.'),
  settings,example,guide,preview,
  el('p','These lab profiles do not list AFM. Confirm provisioning on the target. Configuration acceptance cannot establish live enforcement or traffic delivery.'),
  button,error);
 const current=()=>firewallDraft(choice.value,profile.value);
 function render(){
  const {text,group,key,syntax,request:q}=current();
  guide.replaceChildren(el('p','After verification, open Trace a request offline. Try '+q.source+' to TCP '+q.destination+':'+q.port+', then change the source IP to 192.0.2.9 and trace again.'));
  if(key==='source-port')guide.append(el('p','For the first client, compare source port 8080 with 8081. Leave it blank to check how the model handles missing information.'));
  if(key==='decisive')guide.append(el('p','The action uses “accept-decisive”. Compare the spellings under Syntax variations.'));
  if(syntax)guide.append(el('p',variants[syntax][1]+' Expand the preview to compare the exact declaration.'));
  if(key.startsWith('dual-'))guide.append(el('p','Check the enforced and staged rules separately on the same virtual server.'));
  if(group==='waf')guide.append(el('p','Look for the selected ASM policy after the firewall check. Policy selection does not predict an HTTP allow or block decision.'));
  source.textContent=text;
  error.textContent='';
 }
 function populate(){
  const rows=examples.filter(r=>r.group===group.value);
  choice.replaceChildren();
  for(const syntax of [false,true]){
   const category=el('optgroup');
   category.label=syntax?'Syntax variations':'Service examples';
   category.append(...rows.filter(r=>Boolean(r.syntax)===syntax).map(r=>new Option(r.label,r.id)));
   choice.append(category);
  }
  choice.value=group.value+'-standard';
  render();
 }
 group.onchange=()=>{pending();populate()};
 profile.onchange=choice.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const draft=current();
  button.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text)}
  catch{error.textContent='Unable to verify this firewall example. Check the draft and try again.'}
  finally{button.disabled=false}
 };
 populate();
}
