// A suggestion is usable as a separate exercise only after exact input,
// paired evidence, and strict replay checks. Never edit the original.
import {modeledBaseline} from './merge-generator.mjs';
import {generateServiceFix,serviceFixes} from './rc88-service-fixes.mjs';

const serviceExamples=serviceFixes.map(({index})=>generateServiceFix(index));
export function adjustedExample(text){
 const prefix=/\/Common\/(vx|shopwest)_/.exec(text)?.[1];
 if(prefix){
  const rename=s=>s.replaceAll('/Common/qa_','/Common/'+prefix+'_');
  for(const service of serviceExamples)if(rename(service.original)===text)
   return {change:rename(service.corrected),reason:service.reason};
 }
 // Only the standalone DNS listener may change ports. A publication may
 // contain a separate HTTPS endpoint and correctly configured DNS listeners.
 if(/^ltm virtual \/Common\/[\w.-]+ \{ destination \/Common\/[\d.]+:443 ip-protocol (udp|tcp) profiles \{ \/Common\/\1 \{ \} \/Common\/dns \{ \} \} \}\n$/.test(text))
  return {change:text.replace(':443 ',':53 '),reason:'Use the standard DNS port only for an ordinary DNS service. Check UDP and TCP queries against the selected listener.'};
 const edits=[
  ['ip-protocol udp profiles { /Common/udp { } /Common/clientssl','ip-protocol udp profiles { /Common/udp','ip-protocol tcp profiles { /Common/tcp','Switch to TCP only for a stream TLS service. Confirm the TLS handshake. A datagram service needs a separate DTLS design.'],
  ['ltm lsn-pool ','5000-4000','4000-5000','Use an ascending translation range. Verify available ports and translated connections.'],
  ['ltm profile client-ssl ','cert /Common/edge91_absent.crt ','','This example inherits the parent certificate. Check the certificate, key binding and hostname before use.'],
  ['asm policy ','encoding nosuchcharset','encoding utf-8','Choose an encoding that matches the application. Check inspection using valid and invalid requests.']
 ];
 for(const [marker,from,to,reason] of edits)
  if(text.includes(marker)&&text.split(from).length===2)return {change:text.replace(from,to),reason};
 return null;
}

const topics={
 19:'CGNAT · Reversed ports',34:'TLS · Missing certificate',37:'ASM · Unknown encoding',
 319:'ASM · Inactive policy',320:'ASM · Inactive policy with logging',552:'HTTPS · Zero interval',
 553:'HTTPS · Zero timeout',609:'Pool · Three required, two available',895:'IPv4 · 33-bit mask',
 73:'UDP DNS · Port 443',74:'TCP DNS · Port 443',91:'TLS · UDP listener'
};
export function mountRemedies(data,root,{pending,apply}){
 const settings=document.createElement('div');
 settings.className='stackSettings';
 function select(title,id,choices){
  const label=document.createElement('label'),control=document.createElement('select');
  label.textContent=title;
  control.id='vRemedy'+id;
  for(const [value,name] of choices)control.add(new Option(name,String(value)));
  control.onchange=()=>{pending();refresh()};
  label.append(control);
  settings.append(label);
  return control;
 }
 const topic=select('Example','Case',data.examples.map(({index,part},i)=>[i,topics[index]+
  (part==='variants'?' · vx':part==='followup'?' · shopwest':'')]));
 const profile=select('Lab profile','Profile',data.profiles.map(p=>[p,p.toUpperCase().replace(',',' + ')]));
 const mode=select('Version','Mode',[['original','Accepted with review'],['alternative','Suggested change'],['broken','Rejected example']]);
 const description=document.createElement('p'),note=document.createElement('p');
 description.textContent='Check each version separately. For the original, choose Rehearse rollback offline in the results. The suggested change can alter service behavior.';
 const details=document.createElement('details'),summary=document.createElement('summary'),preview=document.createElement('pre');
 summary.textContent='Preview configuration';
 details.append(summary,preview);
 const button=document.createElement('button');
 button.type='button';
 button.id='vRemedyCheck';
 button.textContent='Check this version offline';
 function draft(){
  const example=data.examples[topic.selectedIndex];
  const {change,reason}=adjustedExample(example.original);
  const proposal=mode.value==='alternative'?change:mode.value==='broken'?example.broken:example.original;
  const guidance={
   19:'The port range ends at 65536. Choose an ascending range ending at 65535 or lower.',
   34:'The parent profile is missing. Confirm the intended client SSL parent exists.',
   37:'The blocking mode is invalid. Choose a supported mode and verify enforcement.',
   73:'The TCP listener uses a UDP profile. Align the transport and profile.',
   74:'The UDP listener uses a TCP profile. Align the transport and profile.',
   91:'The client SSL profile is on the server side. Check the client-side attachment.'
  }[example.index]??'This version points to a missing pool. Compare the pool name with the suggested change.';
  return {proposal,reason:mode.value==='broken'?guidance:reason};
 }
 function refresh(){
  const value=draft();
  preview.textContent=value.proposal;
  note.textContent=value.reason;
 }
 button.onclick=()=>apply(profile.value,modeledBaseline(profile.value),draft().proposal);
 root.replaceChildren(description,settings,note,details,button);
 refresh();
}
