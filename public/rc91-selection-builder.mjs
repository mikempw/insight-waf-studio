import {selectionExamples} from './rc91-selection-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const groups={
 source:'Source networks',vlan:'VLAN scopes',endpoint:'Address and service port',
 protocol:'Protocol and state'
};
const profiles={'asm,ltm':'ASM + LTM','apm,ltm':'APM + LTM'};
const labels={
 same:'Same address and service port',port:'Separate ports',address:'Separate addresses',
 protocol:'TCP and UDP',disabled:'Second listener disabled',
 'explicit-default':'Default and explicit source /0',source:'Default and narrower source',
 nested:'Nested source networks', 'nested-reversed':'Nested networks in reverse order',
 disjoint:'Two separate source networks','same-source':'Same source network',
 'host-bits':'Source with host bits set','prefix-overflow':'Out-of-range source prefix',
 'wild-port':'Wildcard and exact port','duplicate-wild-port':'Two wildcard ports',
 'wild-port-source':'Narrower source with a wildcard port','wild-address':'Any address and one address',
 'wild-address-port':'Wildcard address and port','duplicate-wild-address':'Two wildcard addresses',
 subnet:'Subnet and host','duplicate-subnet':'Same destination subnet',
 'subnet-source':'Destination subnet and narrower source','network-host-bits':'Destination with host bits set',
 'full-mask':'Default and explicit host mask','protocol-any':'TCP and any protocol',
 'protocol-implicit':'TCP and omitted protocol','same-implicit':'Both protocols omitted',
 'rd-host-bits':'Route domain zero with host bits set','rd-network':'Same source with explicit route domain zero',
 'rd-disjoint':'Separate sources with explicit route domain zero',
 'rd-single-host-bits':'Separate ports and source with host bits set',
 'https-alias':'HTTPS and numeric service port','https-split':'Separate ports with HTTPS alias',
 'vlan-implicit-port':'Separate ports, VLAN flag omitted',
 'vlan-include-port':'Separate ports, VLAN included',
 'any-explicit-implicit':'Any and omitted protocol'
};
function describe(line){
 const vlans=line.match(/ vlans \{ ([^}]+) \} (vlans-enabled|vlans-disabled)?/);
 const scope=!vlans?'All VLANs':(vlans[2]==='vlans-enabled'?'Only ':vlans[2]==='vlans-disabled'?'Except ':'Flag omitted for ')+
  vlans[1].replaceAll('/Common/steer91_','').replace(' ',' + ');
 const get=field=>line.split(' '+field+' ')[1]?.split(' ')[0];
 return {scope,description:[get('destination').replace('/Common/',''),get('mask')&&'mask '+get('mask'),
  get('ip-protocol')?.toUpperCase()||'protocol omitted','from '+(get('source')||'any source'),
  scope,line.endsWith(' disabled }')&&'disabled'].filter(Boolean).join(' · ')};
}
const examples=selectionExamples().map(({id,text})=>{
 const [a,b]=text.trimEnd().split('\n').slice(-2).map(describe);
 const kind=id.startsWith('vlan-')?'vlan':id.startsWith('rd-')||
  ['explicit-default','source','nested','nested-reversed','disjoint','same-source','host-bits','prefix-overflow'].includes(id)?'source':
  id.includes('protocol')||id.includes('implicit')||id==='disabled'?'protocol':'endpoint';
 const variation={same:'Same source',nested:'Nested',split:'Disjoint',protocol:'TCP and UDP'}[id.split('-').at(-1)];
 const label=labels[id]||variation+' · A '+a.scope+' / B '+b.scope;
 return Object.freeze({id,kind,label,a:a.description,b:b.description,text});
});

export function selectionDraft(id,profile){
 const item=examples.find(e=>e.id===id);
 if(!item||typeof profile!=='string'||!Object.hasOwn(profiles,profile))throw Error('Choose a listener example and a lab profile.');
 return Object.freeze({...item,profile,base:modeledBaseline(profile),deploymentEnabled:false});
}

export function mountSelectionBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div');
 settings.className='stackSettings';
 function field(parent,title,id){
  const label=el('label',title),select=el('select');
  select.id='vSelection'+id;
  label.append(select);parent.append(label);
  return select;
 }
 const profile=field(settings,'Modeled profile','Profile');
 for(const [id,label] of Object.entries(profiles))profile.add(new Option(label,id));
 const group=field(settings,'Compare','Group');
 for(const [id,label] of Object.entries(groups))group.add(new Option(label,id));
 const selector=el('div'),example=field(selector,'Listener pair','Case');
 const info=el('div'),guide=el('p');
 info.id='vSelectionPair';info.setAttribute('role','status');
 const preview=el('details'),source=el('pre');
 preview.append(el('summary','Preview both virtual servers and pools'),source);
 const applyButton=el('button','Verify listener pair offline');
 applyButton.type='button';applyButton.id='vSelectionGenerate';
 const error=el('p');
 error.setAttribute('role','alert');
 root.replaceChildren(el('p','Each virtual server sends traffic to its own example pool. Compare which requests could reach A or B.'),settings,selector,info,guide,preview,applyButton,error);
 const current=()=>selectionDraft(example.value,profile.value);
 function render(){
  const draft=current();
  info.replaceChildren(el('p','A · '+draft.a),el('p','B · '+draft.b));
  source.textContent=draft.text;
  guide.textContent=draft.kind==='vlan'?
   'In Trace a request offline, compare /Common/steer91_blue with /Common/steer91_green. The example VLANs have no physical interfaces.':
   'After verification, open Trace a request offline. Try TCP to 198.51.100.91 on port 443 from 192.0.2.25 and 192.0.2.210. This models a new connection without sending packets.';
  error.textContent='';
 }
 function populate(){
  example.replaceChildren(...examples.filter(row=>row.kind===group.value).map(row=>new Option(row.label,row.id)));
  if(group.value==='source')example.value='disjoint';
  render();
 }
 group.onchange=()=>{pending();populate()};
 example.onchange=profile.onchange=()=>{pending();render()};
 applyButton.onclick=async()=>{
  if(applyButton.disabled)return;
  const draft=current();
  applyButton.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text)}
  catch{error.textContent='Unable to check the pair. Check your inputs and retry.'}
  finally{applyButton.disabled=false}
 };
 populate();
}

// Only the fixed pair may suggest another example. The caller must still
// confirm the exact rejection and alternative on both model inventories.
export function selectionAlternative(text){
 const id=examples.find(row=>row.text===text)?.id;
 if(!id)return null;
 let target,advice;
 if(id.startsWith('vlan-')&&id.endsWith('-same')){
  target=id.slice(0,-4)+'split';
  advice='Keep the VLAN filters and separate the client networks into two non-overlapping /25 ranges.';
 }else if(['same-source','explicit-default','host-bits','prefix-overflow'].includes(id)){
  target='disjoint';
  advice='Use valid network addresses and distinct source ranges. The example restricts both listeners to separate /25 networks.';
 }else if(['rd-network','rd-host-bits','rd-single-host-bits'].includes(id)){
  target='rd-disjoint';
  advice='Clear host bits and split the sources. This example serves both networks on port 443 with explicit route domain zero on B.';
 }else if(id==='duplicate-wild-port'){
  target='wild-port';
  advice='Give B an explicit port and check its precedence over A.';
 }else if(id==='https-alias'){
  target='https-split';
  advice='HTTPS names port 443. Move A to port 8443 to avoid the duplicate binding.';
 }else if(['duplicate-subnet','duplicate-wild-address','network-host-bits'].includes(id)){
  target=id==='duplicate-wild-address'?'wild-address':'subnet';
  advice='Use an aligned network address for A and a specific host for B. Check which pool receives traffic to that host.';
 }else if(['same','disabled','full-mask','same-implicit','any-explicit-implicit'].includes(id)){
  target='port';
  advice='Compare distinct ports. This alternative uses two enabled TCP listeners on ports 443 and 8443.';
 }else return null;
 return [advice,examples.find(row=>row.id===target).text];
}
