import {firewallAlternative} from './rc91-firewall-alternatives.mjs';
import {wafAlternative} from './rc91-waf-alternatives.mjs';
import {routingAlternative} from './rc91-routing-builder.mjs';
import {tierAlternative,tierDraftForText} from './rc91-priority-builder.mjs';
import {selectionAlternative} from './rc91-selection-builder.mjs';
// Compare only fixed lab examples. Do not patch or infer names from a customer draft.
import {buildService,serviceLinks} from './rc91-service-builder.mjs';
import {modeledBaseline} from './merge-generator.mjs';
import {matrixLookup} from './rc88-full-lookup.mjs';

const profiles=['asm,ltm','apm,ltm'];
async function digest(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
let examples;
function corrections(){
 const table=new Map();
 for(let mask=0;mask<32;mask++){
  const options=Object.fromEntries(['asm','apm','afm','dns','net'].map((k,i)=>[k,!!(mask&(1<<i))]));
  const normal=buildService(options);
  for(const link of serviceLinks(options)){
   const draft=buildService({...options,link,missing:true});
   table.set(draft.proposal,[draft.remedy,normal.proposal]);
  }
  for(const context of ['web-no-http','tcp-clientside','tcp-serverside','http-clientside','http-serverside']){
   const draft=buildService({...options,context});
   const fixed=buildService({...options,context:context==='web-no-http'?'web-http':'forward'});
   table.set(draft.proposal,[draft.remedy,fixed.proposal]);
   if(context==='web-no-http'&&options.apm){
    const all=text=>text.replace(/\/Common\/(tcp|http) \{ \}/g,'/Common/$1 { context all }');
    table.set(all(draft.proposal),[draft.remedy,all(fixed.proposal)]);
   }
  }
 }
 if(table.size!==384)throw Error('Unexpected service comparison count.');
 return table;
}
// Minimal listener controls use explicit context all. Both hashes must
// still resolve to the exact paired observations before anything is shown.
function minimalComparison(text){
 if(!text.startsWith('ltm virtual /Common/ctx91_listener ')||text.split('\n').length!==2)return null;
 const side=/\/Common\/(tcp|http) \{ context (?:clientside|serverside) \}/;
 if(side.test(text))return ['Apply the one-sided profile to both sides.',text.replace(side,'/Common/$1 { context all }')];
 if(!text.includes('/Common/websecurity { }')||text.includes('/Common/http '))return null;
 const at=text.includes(' /Common/tcp { }')?' /Common/tcp { }':' profiles {';
 return ['Restore the HTTP profile without changing TLS.',text.replace(at,at+' /Common/http { }')];
}
// The same rejected TLS declaration can be the extra object in a pair
// or a requested member of a triple. Keep both intentions separate.
const noComparisons=Object.freeze([]);
let families;
async function familyIndex(){
 const [{pairs},{buildPair},{buildTriple,tripleOptions}]=await Promise.all([
  import('./rc91-pair-templates.mjs'),import('./rc91-pair-builder.mjs'),import('./rc91-triple-builder.mjs')
 ]);
 const index=new Map();
 function include({proposal,correction}){
  if(!index.has(proposal))index.set(proposal,[]);
  index.get(proposal).push(correction);
 }
 for(const [key] of pairs){
  const [first,second]=key.split('+');
  include(buildPair({first,second,variant:'controls'}));
 }
 for(const {index} of tripleOptions())include(buildTriple({index,variant:'control'}));
 return index;
}

export async function familyComparisons(base,proposal,profile){
 try{
  if(!profiles.includes(profile)||base!==modeledBaseline(profile)||
     typeof proposal!=='string'||proposal.length>512||!proposal.endsWith('\n'))return noComparisons;
  families??=familyIndex();
  const matches=(await families).get(proposal);
  if(!matches)return noComparisons;
  if(matches.length!==1&&(matches.length!==2||matches[0].kind!=='remove'||matches[1].kind!=='repair'||
    matches[0].before!==matches[1].before||!matches[1].before.startsWith('ltm profile client-ssl ')))return noComparisons;
  const original=await digest(proposal),rows=[];
  for(const {proposal:text,kind,guidance} of matches){
   const sha256=await digest(text);
   let strict;
   for(const modules of profiles){
    const scope={modules,version:'17.5.1.6',build:'0.0.25',baselineSha256:await digest(modeledBaseline(modules))};
    const source=matrixLookup({...scope,proposalSha256:original});
    const result=matrixLookup({...scope,proposalSha256:sha256});
    if(![source,result].every(r=>r?.exact&&!r.conflict&&!r.template&&!r.eligible)||
       !['SYNTAX_REJECTED','MCPD_REJECTED'].includes(source.native)||source.strict!=='FAIL'||source.rollback||
       result.native!=='ACCEPTED'||!['PASS','REVIEW'].includes(result.strict))return noComparisons;
    if(modules===profile)strict=result.strict;
   }
   rows.push(Object.freeze({text,sha256,advice:guidance,kind,strict,family:true,
    eligible:false,deploymentEnabled:false,rollbackVerified:false,nativeVerified:false}));
  }
  return Object.freeze(rows);
 }catch{return noComparisons}
}
export function serviceComparison(base,proposal,profile){
 return compare(base,proposal,profile,false);
}
// Constraints 34 and 33 were separately validated. The latter inherits its
// parent settings and cannot resolve a missing certificate on the former.
export async function clientSslComparison(base,proposal,profile){
 try{
  if(!profiles.includes(profile)||base!==modeledBaseline(profile)||
     proposal!=='ltm profile client-ssl /Common/edge91_ssl { cert /Common/edge91_absent.crt defaults-from /Common/clientssl }\n')return null;
  const text='ltm profile client-ssl /Common/edge91_ssl { defaults-from /Common/clientssl }\n';
  const [original,sha256]=await Promise.all([digest(proposal),digest(text)]);
  for(const modules of profiles){
   const scope={modules,version:'17.5.1.6',build:'0.0.25',baselineSha256:await digest(modeledBaseline(modules))};
   const input=matrixLookup({...scope,proposalSha256:original});
   const example=matrixLookup({...scope,proposalSha256:sha256});
   if(![input,example].every(r=>r?.exact&&!r.template&&!r.conflict&&!r.eligible&&r.native==='ACCEPTED'&&r.codes.length===0)||
      input.strict!=='REVIEW'||input.rollback||input.warnings.length!==3||
      !['UNRESOLVED','SSL_PAIR','ROLLBACK_REQUIRED'].every(code=>input.warnings.includes(code))||
      example.strict!=='PASS'||!example.rollback||example.warnings.length)return null;
  }
  const advice='This separate lab example omits the unresolved certificate and inherits settings from /Common/clientssl. '+
   'Your original profile stays blocked. For your service, configure a valid certificate and its matching key on the target, then verify the TLS handshake and rollback.';
  return Object.freeze({advice,text,sha256,strict:'PASS',clientSsl:true,eligible:false,
   nativeVerified:false,deploymentEnabled:false,rollbackVerified:false});
 }catch{return null}
}
// A valid declaration may disable every backend or have an unattainable
// minimum. These comparisons preserve the original acceptance and risk.
export function capacityComparison(base,proposal,profile){
 return compare(base,proposal,profile,true);
}
function fixedPair(proposal,lookup,alternative){
 const source=lookup(proposal),fix=source&&alternative(proposal);
 const target=fix&&lookup(fix.text);
 if(!target||target.id!==fix.id||target.group!==source.group||!fix.advice)return null;
 return [fix.advice,fix.text];
}
export async function transportReviewComparison(base,proposal,profile){
 try{
  if(typeof proposal!=='string'||proposal.length>4096||!profiles.includes(profile)||
     base!==modeledBaseline(profile))return null;
  const {transportReviewPair}=await import('./rc91-transport-review.mjs');
  const pair=transportReviewPair(proposal);
  if(!pair)return null;
  const [advice,text]=pair;
  // The exact pairs have a traffic block even with a removable graph.
  // Keep the SNI and full-proxy alternatives separate from any new pairs.
  const gateway=proposal.includes(' serverssl-use-sni enabled ')&&
   proposal.includes(' /Common/http2 { ')&&text.includes(' /Common/http2 { ')&&
   !text.includes(' serverssl-use-sni ');
  const proxy=(proposal.includes(' /Common/fastL4 { ')||proposal.includes(' ip-protocol udp '))&&
   text.includes(' ip-protocol tcp ')&&text.includes(' /Common/tcp { ')&&!text.includes(' /Common/fastL4 ');
  if(!gateway&&!proxy)return null;
  return await trafficPair(proposal,advice,text);
 }catch{return null}
}
// Compare the two recorded ports only. A retained destination address has a
// different alternative that changes both flags, and must be called out.
export async function dnatComparison(base,proposal,profile){
 try{
  if(typeof proposal!=='string'||proposal.length>4096||!profiles.includes(profile)||
     base!==modeledBaseline(profile))return null;
  const lines=proposal.split('\n'),pool=lines[2],listener=lines[3];
  if(lines.length!==5||lines[4]||!pool.startsWith('ltm pool ')||pool.split(':8443 ').length!==3||
     !listener.startsWith('ltm virtual ')||!listener.includes(':443 ip-protocol tcp ')||
     listener.split(' translate-port disabled ').length!==2)return null;
  const both=listener.includes(' translate-address disabled ');
  const text=proposal.replace(' translate-port disabled ',' translate-port enabled ')
    .replace(' translate-address disabled ',' translate-address enabled ');
  const advice=both?
   'This comparison enables both address and port translation. The modeled destination changes from the listener address on port 443 to a pool member address on port 8443. Confirm both changes are intended and test the backend and return path.':
   'The listener retains port 443, but both pool members specify 8443. This comparison enables port translation to 8443. Confirm which port the backend serves and test the connection.';
  return await trafficPair(proposal,advice,text);
 }catch{return null}
}
async function trafficPair(proposal,advice,text){
 const [original,sha256]=await Promise.all([digest(proposal),digest(text)]);
 if(original===sha256)return null;
 for(const modules of profiles){
  const scope={modules,version:'17.5.1.6',build:'0.0.25',baselineSha256:await digest(modeledBaseline(modules))};
  const input=matrixLookup({...scope,proposalSha256:original});
  const alternative=matrixLookup({...scope,proposalSha256:sha256});
  if(![input,alternative].every(r=>r?.exact&&!r.conflict&&!r.template&&!r.eligible&&r.native==='ACCEPTED'&&r.strict==='PASS'))return null;
 }
 return Object.freeze({advice,text,sha256,strict:'PASS',trafficReview:true,eligible:false,
  nativeVerified:false,deploymentEnabled:false,rollbackVerified:false});
}
export async function comparisonGuidance(base,proposal,profile){
 try{
  if(!profiles.includes(profile)||base!==modeledBaseline(profile)||
     typeof proposal!=='string'||proposal.length>4096)return null;
  const {guidance}=await import('./rc91-comparison-data.mjs');
  const proposalSha256=await digest(proposal);
  if(!guidance[proposalSha256])return null;
  for(const modules of profiles){
   const r=matrixLookup({modules,version:'17.5.1.6',build:'0.0.25',proposalSha256,
    baselineSha256:await digest(modeledBaseline(modules))});
   if(!r?.exact||r.template||r.conflict||r.eligible||r.strict!=='FAIL'||
      !['INPUT_REJECTED','SYNTAX_REJECTED','MCPD_REJECTED'].includes(r.native))return null;
  }
  return guidance[proposalSha256];
 }catch{return null}
}

async function compare(base,proposal,profile,capacity){
 try{
  if(typeof proposal!=='string'||proposal.length>4096||!profiles.includes(profile)||
     base!==modeledBaseline(profile))return null;
  const row=capacity?tierDraftForText(proposal):null;
  const admin=proposal.includes('ltm node /Common/edge91_a ')?
   (await import('./rc91-availability-builder.mjs')).adminPair(proposal,capacity):null;
  if(capacity&&!admin&&(!row||(!row.id.startsWith('all-')&&row.group!=='minimum')))return null;
  examples??=corrections();
  let probe=false,linked=false;
  let pair=admin??examples.get(proposal)??minimalComparison(proposal)??selectionAlternative(proposal)??tierAlternative(proposal)??routingAlternative(proposal)??wafAlternative(proposal)??firewallAlternative(proposal);
  if(!pair&&proposal.includes('ltm virtual /Common/ports91_vip ')){
   const {fireportsPair}=await import('./rc91-fireports-builder.mjs');
   pair=fireportsPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/method91_vip ')){
   const {methodsPair}=await import('./rc91-methods-builder.mjs');
   pair=methodsPair(proposal);
  }
  if(!pair&&proposal.includes('/Common/stick91_service ')){
   const [{persistenceAlternative},{persistenceForText}]=await Promise.all([
    import('./rc91-persistence-alternatives.mjs'),import('./rc91-persistence-builder.mjs')
   ]);
   pair=fixedPair(proposal,persistenceForText,persistenceAlternative);
   if(!pair){
    const {sourceMaskPair}=await import('./rc91-sourcemask-builder.mjs');
    pair=sourceMaskPair(proposal);
   }
   if(!pair&&proposal.includes('ltm persistence cookie /Common/stick91_browser ')){
    const {cookiePair}=await import('./rc91-cookieprofile-builder.mjs');
    pair=cookiePair(proposal);
   }
  }
  if(!pair&&(proposal.includes('ltm profile http /Common/stick91_front ')||
    proposal.includes('ltm virtual /Common/stick91_shop_service '))){
   const {httpOptionsPair}=await import('./rc91-httpoptions-builder.mjs');
   pair=httpOptionsPair(proposal);
  }
  if(!pair&&proposal.includes('/Common/snat91_service ')){
   const [{snatAlternative},{snatForText}]=await Promise.all([
    import('./rc91-snat-alternatives.mjs'),import('./rc91-snat-builder.mjs')
   ]);
   pair=fixedPair(proposal,snatForText,snatAlternative);
  }
  if(!pair&&proposal.includes('source-address-translation')&&proposal.includes('_service ')){
   const {variedSnatPair}=await import('./rc91-snat-alternatives.mjs');
   pair=await variedSnatPair(proposal);
  }
  if(!pair&&proposal.includes('ltm pool /Common/health91_pool ')){
   const {healthPair}=await import('./rc91-health-builder.mjs');
   pair=healthPair(base,proposal,profile);
   probe=!!pair&&proposal.includes(' /Common/health91_probe {');
  }
  if(!pair&&proposal.includes(' /Common/inspect91_probe {')){
   const {cadencePair}=await import('./rc91-probes-examples.mjs');
   pair=cadencePair(proposal);
   probe=!!pair;
  }
  if(!pair&&proposal.includes('ltm pool /Common/ceiling91_pool ')){
   const {ceilingPair}=await import('./rc91-ceilings-examples.mjs');
   pair=ceilingPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/fplab_vip ')){
   const {fastpathPair}=await import('./rc91-fastpath-examples.mjs');
   pair=fastpathPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/fpcontrol_vip ')){
   const {fpcontrolPair}=await import('./rc91-fpcontrol-examples.mjs');
   pair=fpcontrolPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/h2r_vip ')){
   const {h2routerPair}=await import('./rc91-h2router-examples.mjs');
   pair=h2routerPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/h2lab_vip ')){
   const {h2Pair}=await import('./rc91-h2-examples.mjs');
   pair=h2Pair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/h2extra_vip ')){
   const {h2extraPair}=await import('./rc91-h2extra-examples.mjs');
   pair=h2extraPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/h2mode_vip ')){
   const {h2modePair}=await import('./rc91-h2mode-examples.mjs');
   pair=h2modePair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/sni91_vip ')){
   const {sniPair}=await import('./rc91-sni-examples.mjs');
   pair=sniPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/tls91_vip ')){
   const {tlsstackPair}=await import('./rc91-tlsstack-examples.mjs');
   pair=tlsstackPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/host91_vip ')){
   const {hostnamesPair}=await import('./rc91-hostnames-examples.mjs');
   pair=hostnamesPair(proposal);
  }
  if(!pair&&proposal.includes('ltm virtual /Common/base91_vip ')){
   const {tlsparentPair}=await import('./rc91-tlsparent-examples.mjs');
   pair=tlsparentPair(proposal);
  }
  if(!pair&&(proposal.includes('ltm virtual /Common/seq91_vip ')||proposal.includes('ltm virtual /Common/qa_vip '))){
   const {tlssequencePair}=await import('./rc91-tlssequence-examples.mjs');
   pair=tlssequencePair(proposal);
  }
  // The original monitor has an archived comparison. Its two renamed
  // declarations need their own warning and accepted hashes on both VEs.
  const renamed=!pair&&/^ltm monitor https \/Common\/(?:vx|shopwest)_health \{ defaults-from \/Common\/https interval 5 timeout 5 \}$/m.test(proposal);
  if(renamed)pair=['Keep the five-second interval and compare a 16-second timeout. Check the expected time to detect a failed member.',
   proposal.replace('interval 5 timeout 5 }','interval 5 timeout 16 }')];
  if(!pair){
   if(capacity)return null;
   const choices=await familyComparisons(base,proposal,profile);
   if(choices.length)return choices.length===1?choices[0]:null;
   const {links,targets}=await import('./rc91-comparison-data.mjs');
   const link=links[await digest(proposal)];
   if(!link)return null;
   const [target,advice]=link;
   const text=targets[target];
   if(typeof text!=='string'||await digest(text)!==target)return null;
   pair=[advice,text];
   linked=true;
  }
  const [advice,text]=pair;
  const [original,sha256]=await Promise.all([digest(proposal),digest(text)]);
  let strict;
  for(const modules of profiles){
   const scope={modules,version:'17.5.1.6',build:'0.0.25',baselineSha256:await digest(modeledBaseline(modules))};
   const prior=matrixLookup({...scope,proposalSha256:original});
   const accepted=matrixLookup({...scope,proposalSha256:sha256});
   // A timing warning cannot count as acceptance or rejection. An exact
   // preset can still illustrate how to remove that warning on both VEs.
   const timing=(probe||renamed)&&prior?.native==='MONITOR_WARNING'&&prior.strict==='REVIEW'&&
    prior.warnings.includes('MONITOR_TIMING')&&!prior.conflict;
   if(renamed&&!timing||linked&&prior?.strict!=='FAIL')return null;
   if(capacity){
    if(prior?.native!=='ACCEPTED'||prior.strict!=='PASS'||accepted?.strict!=='PASS'||prior.conflict||accepted.conflict)return null;
    // Exact three-member presets only. A modeled inverse does not make
    // an unattainable activation minimum safe for traffic.
    if(row?.group==='minimum'&&!(Number(row.id.slice('minimum-'.length))>3))return null;
   }else if(!timing&&!['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(prior?.native))return null;
   if((!timing&&!prior?.exact)||!accepted?.exact||prior.conflict||accepted.conflict||
      accepted.native!=='ACCEPTED'||!['PASS','REVIEW'].includes(accepted.strict)||
      prior.eligible||accepted.eligible||prior.template||accepted.template)return null;
   if(modules===profile)strict=accepted.strict;
  }
  return Object.freeze({advice,text,sha256,strict,...(linked?{linked:true,nativeVerified:false}:{}),eligible:false,deploymentEnabled:false,rollbackVerified:false});
 }catch{return null}
}
