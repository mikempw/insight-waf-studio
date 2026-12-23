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

function comparison(row,rows){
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
 select.onchange=()=>{
  const index=select.selectedIndex;
  action.textContent=(scenarios[index]??scenarios[0])[1];
  checks.hidden=index!==1&&index!==2;
  example?.show(index);
 };
 select.onchange();
 guide.append(label,action,checks);
 if(example)guide.append(...example.elements,make('p','A temporary LDAP value cannot prove authentication. Never paste secrets here.'));
 detail.append(guide);
}
