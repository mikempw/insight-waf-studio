import {accessRecoveryAdvice} from './rollback-evidence.mjs';
// Local decision aid. The selected scenario never becomes device evidence.
const ldap='apm aaa ldap';
const probes=new Map([
 [ldap,'Keep credentials out of Studio, configuration exports and Git. On an isolated directory, use protected secret references for a disposable account and the original binding. Check an allowed bind and a denied bind. After restoration, verify the original binding and revoke the disposable secret.'],
 ['apm profile access','Compare policy branches, logging and listener associations. Test an allowed session and a denied session before and after restoration.'],
 ['apm resource webtop','Check resource assignments and compare what an allowed user and a denied user can see.'],
 ['apm url-filter','Compare category assignments and test one allowed URL and one blocked URL.'],
 ['security firewall policy','Check attachments and rule order. Compare allowed and denied flows at each affected listener.'],
 ['security firewall rule-list','Find every policy using the list. Compare rule order and allowed and denied flows.'],
 ['gtm datacenter','Check server and link associations and compare availability in DNS responses.'],
 ['gtm pool a','Check member health and compare A records with a healthy and an unavailable member.'],
 ['gtm wideip a','Check referenced pools and compare the DNS answer and fallback behavior.'],
 ['gtm link','Compare datacenter membership, link health and failover behavior.'],
 ['ltm profile analytics','Check attached listeners and compare metrics from a known test request.'],
 ['ltm lsn-pool','Check address ranges and listener bindings. Compare translated addresses and ports.'],
 ['pem policy','Compare subscriber classification and enforcement for matching and unrelated traffic.'],
 ['security anti-fraud profile','Check listener attachments and compare expected alerts using synthetic requests.']
]);

const readbackLabels=new Map([
 ['READABLE','Listing succeeded'],
 ['HIDDEN','Object family unavailable for listing'],
 ['UNKNOWN','No conclusive listing result']
]);

function appendReadback(guide,make,family,record){
 if(record?.family!==family||!readbackLabels.has(record.asm)||!readbackLabels.has(record.apm))return;
 const results=make('ul');
 results.append(make('li','ASM + LTM · '+readbackLabels.get(record.asm)),
  make('li','APM + LTM · '+readbackLabels.get(record.apm)));
 guide.append(make('p','RC.88 lab readback for '+family+' on two sandbox profiles'),results,
  make('p','These separate checks only tested whether the family could be listed. They do not establish object presence or absence, validate credentials, verify rollback or approve deployment. The original review stays open.'));
}

const scenarios=[
 ['Readback missing or incomplete','Stop before applying anything. Confirm licensing, provisioning, partition and read permissions. List the object family and its dependencies on the intended target. A failed lookup cannot prove absence.'],
 ['Confirmed absent','Verify the complete list shows no object with this name in the intended partition. Record existing dependencies. Plan to remove only new objects, detaching consumers first. Never remove a shared dependency.'],
 ['Already exists','Capture the current settings, references and consumers. Compare the proposed change with this original. Plan to restore previous values and bindings in dependency order. Do not delete an existing object.'],
 ['Baseline changed','Stop. Discard the stale plan and its undo. Compare fresh readback with the original to identify drift. Rebuild the change and recovery plan against the new baseline.']
];

// The lab controls use one declaration per line. Never suggest a dependency
// sequence if the proposed inverse omits, duplicates or reorders a consumer.
const families=new Map([
 ['apm profile access',['apm policy access-policy','apm profile access']],
 ['gtm wideip a',['gtm pool a','gtm wideip a']],
 ['gtm link',['gtm datacenter','gtm link']]
]);
function completeControl(row,control){
 const change=control.example?.change;
 if(control.modeledRollback!==true||typeof change!=='string'||typeof control.undo!=='string'||
    !change.endsWith('\n')||!control.undo.endsWith('\n')||
    /password|private-key|@EPHEMERAL@/i.test(change))return false;
 const family=row.hiddenNamespace;
 const lines=change.slice(0,-1).split('\n');
 const expected=[...(families.get(family)??[family])];
 if(family==='apm profile access'&&lines.length===6)
  expected.push('ltm node','ltm node','ltm pool','ltm virtual');
 if(lines.length!==expected.length||lines.length!==row.checkpoint?.prefixes)return false;
 const objects=lines.map((line,i)=>{
  const header=line.split(' {')[0];
  if(!header.startsWith(expected[i]+' /Common/')||!/^\/Common\/[a-zA-Z0-9_.-]+$/.test(header.slice(expected[i].length+1))||
     !line.startsWith(header+' {')||!line.endsWith('}'))return null;
  return header;
 });
 const undo=control.undo.slice(0,-1).split('\n');
 if(objects.includes(null)||new Set(objects).size!==objects.length||undo.length!==objects.length)return false;
 const order=objects.map(object=>undo.indexOf('delete '+object));
 if(order.some(i=>i<0))return false;
 if(order.length===6)return order[5]<order[1]&&order[1]<order[0]&&order[5]<order[4]&&
  order[4]<order[2]&&order[4]<order[3];
 return order.length===1||order[1]<order[0];
}

function recoveryCaution(family){
 switch(family){
  case 'apm profile access':
   return 'Partial change risk. The access policy alone failed strict rollback checks. Keep the new policy and its profile together. If only the policy exists, stop and inspect the actual state before planning recovery. '+accessRecoveryAdvice;
  case 'gtm wideip a':
   return 'Partial change risk. The empty A pool alone failed strict rollback checks. The separate round-robin pool example uses different settings. Keep the pool and wide IP together. If only the pool exists, stop and inspect its users before planning recovery.';
  case 'gtm link':
   return 'Check whether the datacenter existed before the change. Recover the link before removing a newly created datacenter. Preserve shared datacenters.';
  case 'apm url-filter':
   return 'The APM + LTM trial only validated and discarded the URL filter batches. The recorded live restoration used APM + ASM + LTM + SWG. Do not assume the same recovery on a different module set.';
 }
}

// RC.46 declaration identities. Counts and profile alone cannot distinguish
// e.g. an AFM policy from a rule list. Tests resolve each source in the corpus.
const identities=new Map([
 ['ltm-corrected #15',['asm,ltm','apm profile access','apm,ltm','rc29-access #0','9d8a954732f54c367256c8653f447b5403020c59d1d81ed0757dc481ab3de823']],
 ['rc29-provisioned #7',['asm,ltm,swg','apm url-filter','apm,asm,ltm,swg','RC.46 URL filter','7b4a62440f0576db4258f4a736458543cf1fa613e287710f1793393476bf5c91']],
 ['rc41-primary #0',['asm,ltm','apm profile access','apm,asm,ltm','rc41-mixed #1','50b935c266d482df8fa1868121aff27000e5a049d59502adee794f0686283bfc']],
 ['rc41-primary #1',['asm,ltm','apm profile access','apm,asm,ltm','rc41-mixed #2','3b899ec6c94c086910a2f05e9e00a30157b5efc02983d053a72a3a6b11e3762c']],
 ['rc41-primary #2',['asm,ltm','apm aaa ldap','apm,asm,ltm','rc41-mixed #3','b35e398a099b1ddb3bc44e65ccd6a9cbfb82a55bdec3326e238125e0e9307a90']],
 ['ve-verdicts #27',['asm,ltm','security firewall policy','afm,asm,ltm','ve-enabled #2','ae77b3f82a3b59045070a72b01414dd821374de8581c9aa28364efbf4edec28e']],
 ['ve-verdicts #28',['asm,ltm','security firewall rule-list','afm,asm,ltm','ve-enabled #3','cd2b39d8bc13a3852f9992483d3a7770ef8ddd722f4f396691d6764f8473f98b']],
 ['ve-verdicts #36',['asm,ltm','apm resource webtop','apm,asm,ltm','rc41-mixed #0','24cad6c7a236cf21ce1ed5d7ddb020c098f8840473fe42d45ce3687deb718241']],
 ['ve-verdicts #37',['asm,ltm','gtm datacenter','asm,gtm,ltm','rc29-dns #0','aba8642002cf6849e690ec8622854f6f1425e92a37435d406491ba7e7aae1438']],
 ['ve-verdicts #38',['asm,ltm','gtm pool a','asm,gtm,ltm','rc29-dns #1','63ef8e340dc32800c16560019bf477cb047fa9e0ca1f7ef3e17bf835bb0ed56b']],
 ['ve-verdicts #40',['asm,ltm','gtm wideip a','asm,gtm,ltm','rc29-dns #3','09b794fa04f4d5af2363d8210a4221be32856d0bf685e41a748077d8e6684370']],
 ['ve-verdicts #42',['asm,ltm','ltm profile analytics','asm,avr,ltm','ve-enabled #26','e90cdcd98cf3ead86d6f09c4f94338166a9a2fa8e362393c9ded149dd75fa5f6']],
 ['ve-verdicts #44',['asm,ltm','ltm lsn-pool','asm,cgnat,ltm','ve-enabled #15','12d26192f62579e0593fd6c3ab78317c539f9c24cc9596b717b9047d4e80c380']],
 ['ve-verdicts #47',['asm,ltm','pem policy','asm,ltm,pem','ve-enabled #16','9fbf5bae1fa97c7e1f76ebb498d8892a97362337fc912d94606b9c11929b08ec']],
 ['ve-verdicts #48',['asm,ltm','security anti-fraud profile','asm,fps,ltm','ve-enabled #17','19a8183a65d287440189aeb04bf990ddbccb2d82265dc8e88b27c9382f7a5d53']],
 ['ve-verdicts #52',['asm,ltm','gtm link','apm,dos,fps,lc,ltm','rc29-provisioned #6','8559ad6f363ac5618fff3148945483a8dc7489b99c7795261851217bfe0222ca']],
 ['ve-verdicts #56',['asm,ltm','apm url-filter','apm,asm,ltm,swg','RC.46 URL filter','7b4a62440f0576db4258f4a736458543cf1fa613e287710f1793393476bf5c91']]
]);

export function controlDigest(row){
 const source=row.validation87?.original,link=identities.get(source),control=row.recoveryControl;
 if(!link||!control||!row.sources?.some(s=>s[1]===source)||row.nativeRecovery||
    row.version!=='17.5.1.6'||row.build!=='0.0.25'||row.reviewAction!=='visibility'||
    row.verdict!=='REVIEW'||row.rollback!==0||row.status!=='ACCEPTED'||
    row.validation87.template!==(row.hiddenNamespace===ldap)||row.modules!==link[0]||
    row.hiddenNamespace!==link[1]||control.modules!==link[2]||control.reference!==link[3])return null;
 return link[4];
}

export function comparison(row,rows){
 if(!controlDigest(row))return null;
 const control=row.recoveryControl;
 if(!control||control.modules===row.modules)return null;
 if(row.hiddenNamespace!==ldap&&!completeControl(row,control))return null;
 const targets=rows.filter(t=>t.modules===control.modules&&t.version===row.version&&t.build===row.build&&
  t.sources?.some(s=>s[1]===control.reference));
 // The RC.46 URL filter is an external control without a dashboard row.
 if(!targets.length&&row.hiddenNamespace==='apm url-filter'&&control.reference==='RC.46 URL filter'&&
   control.modules==='apm,asm,ltm,swg'&&control.externalObjects===1)return control.modules;
 if(targets.length!==1)return null;
 const t=targets[0];
 if(t.status!=='ACCEPTED'||t.hiddenNamespace||t.nativeRecovery?.method!=='live'||
   t.nativeRecovery.objects!==row.checkpoint?.prefixes||!Number.isSafeInteger(t.nativeRecovery.objects)||
   t.nativeRecovery.objects<1||!/^([a-z]+,)*[a-z]+$/.test(t.modules))return null;
 if(row.hiddenNamespace===ldap){
  if(t.reviewAction!=='credentials'||t.validation87?.template!==true||t.verdict!=='REVIEW'||t.rollback!==0)return null;
 }else if(t.verdict!=='PASS'||t.rollback!==1)return null;
 return t.modules;
}

// Pin the exact two synthetic baselines, declarations, inverse and both
// references together. These fingerprints identify examples only. They do
// not attest to atomic execution or authorize recovery of a partial state.
const groupPins=new Map([
 ['ltm-corrected #15','bc2e0e9b3be4dcf9fcdf625cb2649a0be1a331bb65a535a116a7a9193768f73d'],
 ['rc41-primary #0','63c873a1a98b404989491a039fe19404e556f04800a55b18fc8f6ce73326fed2'],
 ['rc41-primary #1','d78faaf804050f6fc9f3cb955c67680e6f105f0d3691a6778f09aed723eaa91c'],
 ['ve-verdicts #40','717673c26957372562ac4f624364d4dd6cf08146c4dbe217ec829ec7dac34a9e']
]);
const needsGroup=family=>family==='apm profile access'||family==='gtm wideip a';

export async function rehearsalGroup(row,rows){
 try{
  const source=row.validation87?.original;
  if(!groupPins.has(source)||!needsGroup(row.hiddenNamespace)||row.sources?.length!==1||
    row.sources[0][1]!==source||row.reviewAction!=='visibility'||row.validation87.template!==false||
    row.version!=='17.5.1.6'||row.build!=='0.0.25'||row.status!=='ACCEPTED'||
    row.verdict!=='REVIEW'||row.rollback!==0||row.nativeRecovery||!comparison(row,rows))return null;
  const {modules,reference,example:{original,provisioned,change},undo}=row.recoveryControl;
  const bytes=new TextEncoder().encode(JSON.stringify([source,row.modules,modules,reference,original,provisioned,change,undo]));
  const digest=await globalThis.crypto.subtle.digest('SHA-256',bytes);
  if(Array.from(new Uint8Array(digest),n=>n.toString(16).padStart(2,'0')).join('')!==groupPins.get(source))return null;
  const objects=change.trimEnd().split('\n').length;
  const group=source==='ve-verdicts #40'?'A pool and wide IP':
   objects===6?'access policy, profile, both nodes, pool and virtual server':'access policy and profile';
  return {group,objects,modules,reference,atomicityVerified:false,partialRecoveryVerified:false,
   deploymentEnabled:false};
 }catch{return null}
}

function groupAdvice(make,row,rows){
 const note=make('p');
 note.setAttribute('aria-live','polite');
 let selection=0;
 return {note,async show(index){
  const current=++selection;
  note.hidden=index!==1&&index!==2;
  note.textContent='';
  if(note.hidden)return;
  if(index===2){
   note.textContent='Stop if any part of the group already exists. The full lab inverse cannot restore a partially populated baseline. Rebuild recovery from current settings and dependencies.';
   return;
  }
  note.textContent='Keep the change blocked while the rehearsal example is checked.';
  const plan=await rehearsalGroup(row,rows);
  if(selection!==current)return;
  note.textContent=plan?
   'Rehearse all '+plan.objects+' objects together in one atomic change ('+plan.group+'). '+
   'Only the complete example has a recorded restoration on '+plan.modules.toUpperCase().replaceAll(',',' + ')+
   ' ('+plan.reference+'). Atomicity remains unverified. Before use, prove that any interruption leaves either the complete group or none of it. '+
   'If a partial state appears, stop, preserve readback and prepare a separate recovery. Do not retry the group or run its full inverse.':
   'The complete example could not be confirmed. Keep the change blocked and rebuild recovery from verified readback.';
 }};
}

// A disposable directory model. Inputs are fixed scenario names only. No
// credentials, caller-supplied observations or live authentication are used.
const ldapTemplates=new Map([
 ['apm,ltm','rc29-apm-controls #10'],
 ['apm,asm,ltm','rc41-mixed #3'],
 ['asm,ltm','rc41-primary #2']
]);
const faults=['allowedDenied','deniedAllowed','timeout','incomplete','restoreFailed',
 'revocationFailed','stillValid','directoryDown','restoredBindFailed'];

export function rehearseLdap(row,baseline,fault='none'){
 const result={synthetic:true,verdict:'REVIEW',deviceContacted:false,rollbackVerified:false,
  deploymentEnabled:false,outcome:'BLOCKED',checks:[]};
 const original=ldapTemplates.get(row?.modules);
 const existing=baseline==='existing';
 if(!original||row.status!=='ACCEPTED'||row.verdict!=='REVIEW'||row.rollback!==0||
    row.version!=='17.5.1.6'||row.build!=='0.0.25'||row.validation87?.template!==true||
    row.validation87.original!==original||row.sources?.length!==1||row.sources[0]?.[1]!==original||
    (row.modules==='asm,ltm'?row.reviewAction!=='visibility'||row.hiddenNamespace!==ldap:
      row.reviewAction!=='credentials'||row.hiddenNamespace!==undefined)||
    (!existing&&baseline!=='absent')||(fault!=='none'&&!faults.includes(fault))||
    (!existing&&fault==='restoredBindFailed'))return result;

 const check=(step,expected,actual)=>result.checks.push({step,expected,actual,matched:expected===actual});
 const before=existing?'original binding':'absent';
 let binding='temporary';
 const directory=new Set(['temporary','control','original']);
 if(fault==='allowedDenied')directory.delete('temporary');
 if(fault==='deniedAllowed')directory.add('unauthorized');
 const bind=identity=>{
  if(fault==='directoryDown'&&!directory.has('temporary'))return 'unreachable';
  if(fault==='timeout'&&identity==='unauthorized')return 'timeout';
  if(fault==='stillValid'&&identity==='temporary')return 'allowed';
  return directory.has(identity)?'allowed':'denied';
 };
 check('Allowed bind','allowed',bind(binding));
 check('Denied bind','denied',bind('unauthorized'));
 // Exercise cleanup even if a bind failed. A failed connection cannot be
 // counted as proof of denial or successful account revocation.
 if(fault!=='restoreFailed')binding=before;
 check('Object after undo',before,binding);
 if(fault!=='revocationFailed')directory.delete('temporary');
 if(fault==='restoredBindFailed')directory.delete('original');
 check('Disposable account','revoked',directory.has('temporary')?'active':'revoked');
 check('Fresh bind after revocation','denied',fault==='incomplete'?'missing':bind('temporary'));
 check(existing?'Original bind after undo':'Independent directory check','allowed',
  existing&&binding!==before?'unconfirmed':bind(existing?'original':'control'));
 result.outcome=result.checks.every(c=>c.matched)?'MATCH':'MISMATCH';
 return result;
}

function ldapExample(make,row){
 const heading=make('p','Synthetic LDAP rehearsal. Review remains open. No directory or BIG-IP was contacted.');
 const list=make('ul');
 const failure=make('p');
 return {elements:[heading,list,failure],show(index){
  const baseline=index===1?'absent':index===2?'existing':null;
  const sample=rehearseLdap(row,baseline);
  const hidden=sample.outcome==='BLOCKED';
  heading.hidden=list.hidden=failure.hidden=hidden;
  list.textContent=failure.textContent='';
  if(hidden)return;
  for(const c of sample.checks)list.append(make('li',c.step+' · expected '+c.expected+', observed '+c.actual));
  const failed=rehearseLdap(row,baseline,'stillValid');
  const retry=failed.checks.find(c=>!c.matched);
  if(retry)failure.textContent='Failure example. '+retry.step+' expected '+retry.expected+
   ', observed '+retry.actual+'. Stop and confirm revocation.';
 }};
}

export function appendReview(detail,row,rows){
 if(row.status!=='ACCEPTED'||row.verdict!=='REVIEW'||row.rollback!==0||
    row.version!=='17.5.1.6'||row.build!=='0.0.25')return;
 const hidden=row.reviewAction==='visibility';
 if(!hidden&&(row.reviewAction!=='credentials'||row.hiddenNamespace))return;
 const family=hidden?row.hiddenNamespace:ldap;
 if(!probes.has(family)||row.validation87?.template!==(family===ldap))return;
 const make=(tag,text='')=>{
  const node=detail.ownerDocument.createElement(tag);
  node.textContent=text;
  return node;
 };
 const guide=make('details');
 guide.append(make('summary','Plan recovery from the original configuration'),
  make('p','Review required for '+family+'. This guide does not contact a device, verify rollback or allow deployment.'));
 const profile=hidden&&comparison(row,rows);
 if(profile)guide.append(make('p','For comparison only, the lab could read this object family with '+
   profile.toUpperCase().replaceAll(',',' + ')+'. Do not change provisioning or reuse the lab undo to clear this review.'));
 const caution=profile&&recoveryCaution(family);
 if(caution)guide.append(make('p',caution));
 appendReadback(guide,make,family,row.readback88);
 const label=make('label','Original object state ');
 const select=make('select');
 for(const [name] of scenarios)select.append(make('option',name));
 label.append(select);
 const action=make('p');
 action.setAttribute('role','status');
 const checks=make('ol');
 checks.append(make('li','Before a sandbox test, preserve a protected recovery copy. Compare fresh readback with the baseline. Verify the inverse for the full change and each partial result. Stop if recovery is uncertain.'),
  make('li',probes.get(family)),
  make('li','On an authorized sandbox with matching build and provisioning, compare the restored objects, dependencies and behavior with the original. If anything differs, isolate the sandbox and investigate before retrying. Repeat strict offline verification on the revised plan.'));
 const example=family===ldap?ldapExample(make,row):null;
 const group=needsGroup(family)?groupAdvice(make,row,rows):null;
 select.onchange=()=>{
  const index=select.selectedIndex;
  action.textContent=(scenarios[index]??scenarios[0])[1];
  checks.hidden=index!==1&&index!==2;
  example?.show(index);
  if(group)return group.show(index);
 };
 select.onchange();
 guide.append(label,action);
 if(group)guide.append(group.note);
 guide.append(checks);
 if(example)guide.append(...example.elements,make('p','A temporary LDAP value cannot prove authentication. Never paste secrets here.'));
 detail.append(guide);
}

// The four known service shapes have different dependencies. A line count
// alone cannot distinguish a reordered undo or a different deletion target.
// This only checks display consistency for fixed examples, never user input.
export function serviceAdvice(row,target){
 const fix=row.correction;
 if(!fix||!target||row.version!=='17.5.1.6'||row.build!=='0.0.25'||
   row.modules!==target.modules||row.version!==target.version||row.build!==target.build||
   row.status!=='ACCEPTED'||row.verdict!=='REVIEW'||row.rollback!==0||
   target.status!=='ACCEPTED'||target.verdict!=='PASS'||target.rollback!==1)return null;
 const original=row.sources[0][2];
 const corrected=target.sources.find(s=>s[1]===fix.reference)?.[2];
 const objects=['ltm virtual /Common/qa_service','ltm pool /Common/qa_pool','ltm node /Common/qa_a','ltm node /Common/qa_b'];
 function check(name,before,after,advice){
  const undo=objects.map(o=>'delete '+o+'\n').join('');
  return corrected===name&&fix.before===before&&fix.after===after&&fix.undo===undo&&
   target.checkpoint?.prefixes===objects.length?advice:null;
 }
 if(original.startsWith('monitor/https-')){
  objects.push('ltm monitor https /Common/qa_health');
  const advice='The corrected HTTPS monitor uses a 5-second interval and a 16-second timeout. Confirm the effective settings and measure outage and recovery times.';
  if(original==='monitor/https-0-16')
   return check('repair/monitor/https-5-4','/Common/https interval 0 timeout','/Common/https interval 5 timeout',advice);
  if(original==='monitor/https-5-0')
   return check('repair/monitor/https-5-4','5 timeout 0 }','5 timeout 16 }',advice);
  return null;
 }
 if(original==='pool/min-active-3')
  return check('pool/min-active-2','{ min-active-members 3 members','{ min-active-members 2 members',
   'No explicit priority groups are configured. Check both members receive new connections, then test each outage and recovery separately. This test cannot prove priority fallback.');
 const threshold=/^pool\/min-active-members\/(\d+)$/.exec(original);
 if(threshold)return check('pool/min-active-members/2','} min-active-members '+threshold[1]+' monitor','} min-active-members 2 monitor',
  'The two members have priorities 10 and 5. Check that the lower group participates when the higher group alone cannot meet the threshold of 2.');
 const mask=/^listener\/(rate-limit-(src|dst)-mask)\/(\d+)$/.exec(original);
 if(mask)return check('listener/'+mask[1]+'/32','object-source-destination '+mask[1]+' '+mask[3]+' pool',
  'object-source-destination '+mask[1]+' 32 pool',mask[2]==='src'?
   'Keep the destination fixed and compare two source addresses below and above rate 100. Verify counters and recovery after the test.':
   'This listener has one IPv4 destination. It cannot prove separate destination limits. Test multiple addresses in a separate sandbox configuration.');
 if(original==='web/binding/inactive'||original==='web/disabled-action'){
  objects.splice(1,0,'ltm policy /Common/qa_bind');
  objects.splice(3,0,'ltm rule /Common/qa_rule','asm policy /Common/qa_waf');
  const advice='Check the effective blocking mode. The active policy and attached iRule alone cannot demonstrate enforcement.';
  return original==='web/binding/inactive'?
   check('repair/waf/attached','/Common/qa_waf { inactive }','/Common/qa_waf { active }',advice):
   check('repair/waf/attached','{ asm disable }','{ asm enable policy /Common/qa_waf }',advice);
 }
 const waf=/^asm\/inactive\/(enabled|disabled)\/(enabled|disabled)\/(https?)\/(log|quiet)$/.exec(original);
 if(!waf)return null;
 objects.splice(1,0,'ltm policy /Common/qa_enforce');
 objects.splice(3,0,'asm policy /Common/qa_guard');
 return check(original.replace('/inactive/','/active/'),'/Common/qa_guard { inactive policy-type','/Common/qa_guard { active policy-type',
  (waf[1]==='disabled'?'Detection only. Activating this policy leaves blocking disabled.':'Blocking is enabled. Confirm a valid request succeeds and a blocking violation never reaches either origin.')+
  ' Policy Builder stays '+waf[2]+'. Test over '+waf[3].toUpperCase()+' and '+
  (waf[4]==='log'?'check the illegal-request log.':'collect policy event evidence separately. No illegal-request log profile is attached.'));
}
