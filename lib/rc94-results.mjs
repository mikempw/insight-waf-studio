export function transition(line){
 const match=/^([ABX]{120}) ([ABX]{1,122}) ([01])$/.exec(line);
 if(!match||line!==match[0])throw Error('Invalid traffic measurement');
 const [,fresh,existing,same]=match;
 const newFailures=[...fresh].filter(x=>x!=='B').length;
 const established=existing==='B'.repeat(122)&&same==='1';
 return {fresh,existing,same,newFailures,established,
  uninterrupted:newFailures===0&&established};
}

// Evaluate the measured service independently of any permission to write.
// Never turn a wrong origin into an expected transition timeout.
export function assessPairedRun(r,policy={}){
 const ensure=x=>{if(!x)throw Error('Incomplete HA trial or invalid HA policy')};
 ensure(policy&&Object.getPrototypeOf(policy)===Object.prototype&&
  Reflect.ownKeys(policy).every(k=>['maxFailedRequests','requireSessionContinuity'].includes(k)));
 const max=policy.maxFailedRequests;
 ensure(max===undefined||Number.isSafeInteger(max)&&max>=0&&max<120);
 ensure(policy.requireSessionContinuity===undefined||typeof policy.requireSessionContinuity==='boolean');
 const automatic=['automatic','takeover'].includes(r.name);
 const connected=['aligned','takeover'].includes(r.name);
 ensure(['planned','mirrored','automatic','aligned','takeover'].includes(r.name)&&r.mirrored===(r.name!=='planned'));
 ensure(typeof r.fresh==='string'&&typeof r.existing==='string'&&['0','1'].includes(r.same));
 if(connected)ensure(r.tmmCount===2&&r.connectedChannels===4);
 else ensure(r.connectedChannels===undefined||r.connectedChannels===0);
 const v=r.verified;
 ensure([1,2].includes(v.before.active)&&v.before.active===v.changed.active&&v.before.active===v.empty.active&&
  v.switched.active===3-v.changed.active&&v.switched.active===v.restored.active&&v.restored.active===v.clean.active);
 ensure(r.localConfigurationRestored===true&&r.serviceRemoved===true&&v.empty.responses===''&&v.clean.responses==='');
 for(const key of ['before','restored'])ensure(v[key].responses==='A'.repeat(16));
 for(const key of ['changed','switched'])ensure(v[key].responses==='B'.repeat(16));
 const m=transition([r.fresh,r.existing,r.same].join(' '));
 const problems=[],warnings=[];
 const mirroring=connected?'CONNECTED':r.mirrored?'UNAVAILABLE':'OFF';
 const missing=[...m.fresh].filter(s=>s==='X').length;
 if(Object.hasOwn(r,'faults')){
  ensure(Array.isArray(r.faults));
  const counts={fresh:0,existing:0};
  for(const fault of r.faults){
   ensure(Array.isArray(fault)&&fault.length===3);
   const [stream,reason,ms]=fault;
   ensure(['fresh','existing'].includes(stream)&&['timeout','connection_error','unexpected_response'].includes(reason));
   ensure(Number.isSafeInteger(ms)&&ms>=0);
   counts[stream]++;
   if(reason==='unexpected_response'&&!problems.includes('UNEXPECTED_RESPONSE'))problems.push('UNEXPECTED_RESPONSE');
  }
  for(const key of ['fresh','existing'])ensure(counts[key]===m[key].split('X').length-1);
 }
 // Diagnostics never override a failed primary probe. They independently
 // catch a lost connection even if the short probe happened to survive.
 for(const key of ['longConnection','patientConnection']){
  if(key==='longConnection'&&connected)ensure(typeof r[key]==='string');
  if(!Object.hasOwn(r,key))continue;
  const match=/^(survived|ConnectionResetError|TimeoutError|BrokenPipeError|RemoteDisconnected|RuntimeError) (0|[1-9][0-9]{0,2}) ([0-9]{1,8})$/.exec(r[key]);
  ensure(match&&match[0]===r[key]&&typeof r[key]==='string'&&
   (match[1]==='survived'?Number(match[2])===115:Number(match[2])<115));
  if(match[1]==='RuntimeError')problems.push('INVALID_DIAGNOSTIC_RESPONSE');
  else if(connected&&m.established&&match[1]!=='survived'&&!problems.includes('DIAGNOSTIC_CONNECTION_LOST'))
   problems.push('DIAGNOSTIC_CONNECTION_LOST');
 }
 if(m.fresh.includes('A')||m.existing.includes('A'))problems.push('WRONG_BACKEND');
 if(missing){
  // A recovery sample must also have succeeded before the measurement ended.
  // Request counts are not an outage duration.
  if(!m.fresh.includes('B')||!m.fresh.endsWith('B'))problems.push('REQUESTS_NOT_RECOVERED');
  else if(max!==undefined&&m.newFailures>max)problems.push('REQUEST_BUDGET_EXCEEDED');
  else if(!problems.includes('UNEXPECTED_RESPONSE'))warnings.push('TRANSIENT_REQUEST_FAILURES');
 }
 if(mirroring==='UNAVAILABLE')problems.push('MIRROR_CHANNELS_UNAVAILABLE');
 if(policy.requireSessionContinuity&&!connected)problems.push('MIRRORING_REQUIRED');
 if(!m.established){
  if(connected||policy.requireSessionContinuity)problems.push('CONNECTION_INTERRUPTED');
  else if(mirroring==='OFF'&&!problems.includes('UNEXPECTED_RESPONSE'))warnings.push('UNMIRRORED_CONNECTION_LOST');
 }
 if(automatic){
  ensure(v.rejoin.responses==='B'.repeat(16)&&[1,2].includes(v.rejoin.active)&&r.peerDuringPause==='active');
  ensure(Array.isArray(r.resume)&&r.resume.length===2&&r.resume.every(x=>['active','standby'].includes(x)));
  // Peer reads were sequential, not proof that both processed traffic.
  // Never approve a change from an ambiguous election sample.
  if(r.resume[0]===r.resume[1])problems.push('ELECTION_UNSETTLED');
 }else ensure(r.resume===undefined&&v.rejoin===undefined&&r.peerDuringPause===undefined);
 const primaryFault=r.faults?.find(([stream])=>stream==='existing')?.[1];
 const establishedOutcome=m.established?'SURVIVED':m.existing.includes('A')?'WRONG_BACKEND':
  primaryFault?primaryFault.toUpperCase():'INTERRUPTED';
 return {establishedOutcome,status:problems.length?'HOLD':warnings.length?'WARNING':'PASS',mirroring,serviceRecovered:true,
  newFailures:m.newFailures,established:m.established,uninterrupted:m.uninterrupted&&!problems.some(p=>p.includes('DIAGNOSTIC')),problems,warnings,
  deploymentEnabled:false};
}
export function checkWorkflows(rows){
 const check=x=>{if(!x)throw Error('Incomplete workflow')};
 check(Array.isArray(rows)&&rows.length===4);
 const seen=new Set();
 for(const r of rows){
  const clean=r.scenario==='clean';
  check((clean||r.scenario==='lost-ack')&&r.version==='17.5.1.6'&&r.build==='0.0.25'&&
   ['asm,ltm','apm,ltm'].includes(r.modules)&&r.result==='OBSERVED'&&r.productionApproved===false&&
   r.cleanup===true&&r.journals==='RECOVERED'&&r.status===(clean?'REHEARSED':'RECOVERED_FAILURE'));
  check(r.offline.rust==='PASS'&&r.offline.wasm==='PASS'&&r.offline.wrongInverse==='FAIL'&&
   r.offline.decision==='REVIEW'&&r.offline.reason==='PRIORITY_EDIT');
  check(r.samples.baseline==='A'.repeat(16)&&r.samples.restored===r.samples.baseline&&
   (clean?r.samples.changed==='B'.repeat(16):!Object.hasOwn(r.samples,'changed')));
  const ops=['inspect','baseline','inspect','apply','inspect',...(clean?['changed']:[]),
    'inspect','inverse','inspect','restored','inspect'];
  check(JSON.stringify(r.calls)===JSON.stringify(ops));
  seen.add(r.modules+'/'+r.scenario);
 }
 check(seen.size===4);
 return {completed:4,clean:2,lostAckRecovered:2,rollbackVerified:true,productionApproved:false};
}
