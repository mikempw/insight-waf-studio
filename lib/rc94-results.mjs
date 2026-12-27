export function transition(line){
 const match=/^([ABX]{120}) ([ABX]{1,122}) ([01])$/.exec(line);
 if(!match||line!==match[0])throw Error('Invalid traffic measurement');
 const [,fresh,existing,same]=match;
 const newFailures=[...fresh].filter(x=>x!=='B').length;
 const established=existing==='B'.repeat(122)&&same==='1';
 return {fresh,existing,same,newFailures,established,
  uninterrupted:newFailures===0&&established};
}

// Keep service recovery, fresh requests and established connections separate.
// A clean final inventory cannot erase a failure in the transition window.
export function assessPairedRun(r){
 const ensure=x=>{if(!x)throw Error('Incomplete HA trial')};
 ensure(['planned','mirrored','automatic','aligned','takeover'].includes(r.name)&&r.mirrored===(r.name!=='planned'));
 ensure(typeof r.fresh==='string'&&typeof r.existing==='string'&&['0','1'].includes(r.same));
 if(['aligned','takeover'].includes(r.name))ensure(r.tmmCount===2&&r.connectedChannels===4);
 const v=r.verified;
 ensure([1,2].includes(v.before.active)&&v.before.active===v.changed.active&&v.before.active===v.empty.active&&
  v.switched.active===3-v.changed.active&&v.switched.active===v.restored.active&&v.restored.active===v.clean.active);
 ensure(r.localConfigurationRestored===true&&r.serviceRemoved===true&&v.empty.responses===''&&v.clean.responses==='');
 for(const key of ['before','restored'])ensure(v[key].responses==='A'.repeat(16));
 for(const key of ['changed','switched'])ensure(v[key].responses==='B'.repeat(16));
 const m=transition([r.fresh,r.existing,r.same].join(' '));
 const problems=[];
 if(m.newFailures)problems.push('REQUEST_LOSS_OR_WRONG_BACKEND');
 if(!m.established)problems.push('CONNECTION_INTERRUPTED');
 if(['automatic','takeover'].includes(r.name)){
  ensure(v.rejoin.responses==='B'.repeat(16)&&[1,2].includes(v.rejoin.active)&&r.peerDuringPause==='active');
  ensure(Array.isArray(r.resume)&&r.resume.length===2&&r.resume.every(x=>['active','standby'].includes(x)));
  if(r.resume[0]===r.resume[1])problems.push('ELECTION_UNSETTLED');
 }
 return {serviceRecovered:true,newFailures:m.newFailures,established:m.established,problems,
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
