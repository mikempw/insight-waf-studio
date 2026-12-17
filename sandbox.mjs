// Bridge to one operator-provisioned Insight Replay controller. The browser
// never supplies hosts, credentials, traffic, patch paths or arbitrary bodies.
import {workspaceRecord,render} from './fleet.mjs';
import https from 'node:https';
import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {check,proposal} from './public/policy.mjs';

export function controller(env){
  if(!env.REPLAY_CONTROLLER)return null;
  const url=new URL(env.REPLAY_CONTROLLER);
  check(url.protocol==='https:'&&url.pathname==='/'&&!url.search&&!url.hash&&!url.username&&!url.password&&env.TOKEN_FILE,'Use a fixed HTTPS controller origin and operator token file.');
  const ca=readFileSync(env.REPLAY_CA_FILE);
  const tokenFile=env.REPLAY_TOKEN_FILE;
  check(tokenFile&&tokenFile!==env.TOKEN_FILE,'Use a separate Replay token file.');
  return bridge((path,body)=>new Promise((resolve,reject)=>{
    const secret=readFileSync(tokenFile,'utf8').trim();
    check(/^[!-~]{32,512}$/.test(secret),'Check the Replay token file.');
    const data=body?Buffer.from(JSON.stringify(body)):null;
    const req=https.request(url,{path,agent:false,ca,rejectUnauthorized:true,minVersion:'TLSv1.2',
      method:data?'POST':'GET',signal:AbortSignal.timeout(8000),
      headers:{Authorization:'Bearer '+secret,'Content-Type':'application/json','Content-Length':data?.length||0}},
      res=>{
        let size=0;
        const chunks=[];
        res.on('error',reject);
        res.on('data',chunk=>{
          size+=chunk.length;
          if(size>2*1024*1024)res.destroy(Error('Controller status exceeds 2 MiB.'));
          else chunks.push(chunk);
        });
        res.on('end',()=>{
          try{
            check(res.statusCode===(data?202:200),'Check controller access, TLS and session state.');
            resolve(JSON.parse(Buffer.concat(chunks)));
          }catch{reject(Error('Controller request failed. Check controller status before retrying.'))}
        });
      });
    req.on('error',()=>reject(Error('Controller unavailable. Verify TLS and check controller state before retrying.')));
    req.end(data);
  }),env.ALLOW_SANDBOX_TEST==='yes',url.host,env.ALLOW_GUIDED_REPLAY==='yes');
}
function summary(s,live=false){
  check(s?.mode==='live' && s.production_applied===false,'Expected the configured isolated Replay controller in live mode.');
  const x=s.session,r=x?.report;
  const count=n=>Number.isSafeInteger(n)&&n>=0?n:null;
  const restored=r?.sandbox_restored===true;
  const complete=!s.busy&&s.operation?.state==='complete'&&s.recovery_required===false&&restored&&
    r?.production_applied===false&&x?.cleanup_verified===true&&x?.capture_gaps===0&&x.records>0&&
    Array.isArray(r.cases)&&r.cases.length===x.records&&r.cases.every(c=>c?.lanes?.baseline?.valid===true&&c?.lanes?.candidate?.valid===true);
  const verdict=r?.verdict==='FAIL'?'FAIL':complete&&r.verdict==='PASS'?'PASS':'INCONCLUSIVE';
  const status=lane=>({valid:lane?.valid===true,status:count(lane?.status),
    decision:lane?.decision==='block'&&lane.receipt_count===0?'block':
      (live?lane?.decision==='allow':lane?.decision!=='block')&&lane?.receipt_count===1?'allow':'unknown'});
  return {busy:s.busy===true,recovery:s.recovery_required!==false,restored,verdict,
    cases:(Array.isArray(r?.cases)?r.cases:[]).slice(0,live?2000:100).map((c,i)=>({id:i+1,expected:['block','allow'].includes(c?.expect)?c.expect:'unknown',baseline:status(c?.lanes?.baseline),candidate:status(c?.lanes?.candidate)})),
    ready:x?.state==='ready',cleanup:x?.cleanup_verified===true,records:count(x?.records),gaps:count(x?.capture_gaps),
    retention:count(x?.seconds_left),failed:String(s.operation?.state).startsWith('failed')};
}
export function bridge(call,writes=false,host='sandbox',guided=false){
  const wizard=guidedBridge(call,guided);
  const tickets=new Map();
  let inFlight=false;
  async function plan(mode){
    check(writes,'Sandbox test operations are disabled by the administrator.');
    check(['blocking','transparent'].includes(mode),'Select a sandbox enforcement mode.');
    const s=await call('/api/status'),x=s.session;
    const view=summary(s);
    check(!x?.guided&&s.busy===false&&!view.failed&&!view.recovery&&view.ready&&view.cleanup&&view.records>0&&view.gaps===0&&view.retention>=60&&
      typeof x.id==='string'&&/^[a-z0-9-]{8,80}$/i.test(x.id),'Prepare a ready capture with verified cleanup, no gaps and at least 60 seconds remaining. Check controller recovery status.');
    const snapshot=await call('/api/snapshots');
    const patch=proposal({policy:{enforcementMode:mode}},snapshot);
    return {session:x.id,records:x.records,patch};
  }
  return {
    logout(owner){tickets.delete(owner);wizard.logout(owner)},
    async action(op,b,owner,valid,match){
      if(op.startsWith('guided-')){
        check(!inFlight,'Another controller request is pending.');
        inFlight=true;
        try{return await wizard.action(op,b,owner,valid,match)}finally{inFlight=false}
      }
      if(op==='status')return {...summary(await call('/api/status')),host,writes};
      check(['review','test'].includes(op)&&!inFlight,'A review or test is already pending. Refresh the controller.');
      inFlight=true;
      try{
        const t=tickets.get(owner);tickets.delete(owner);
        if(op==='review'){
          const p=await plan(b.mode);
          check(valid(),'Sign in again.');
          const ticket=randomUUID();
          tickets.set(owner,{p,ticket,until:Date.now()+60000});
          return {...p,ticket,host};
        }
        check(t&&b.ticket===t.ticket&&b.confirm===t.p.session&&Date.now()<t.until,'Review the current session and confirm its exact ID.');
        const current=await plan(t.p.patch.operations[0].body.enforcementMode);
        check(valid()&&Date.now()<t.until&&JSON.stringify(current)===JSON.stringify(t.p),'Controller changed or review expired. Review again.');
        const accepted=await call('/api/test',{proposal:current.patch});
        check(accepted.queued===true,'Check controller status before retrying.');
        return {queued:true};
      }finally{inFlight=false}
    }
  };
}

const hex=(v,n=64)=>typeof v==='string'&&v.length===n&&/^[0-9a-f]+$/.test(v);
const inRange=(v,max,min=1)=>Number.isInteger(v)&&v>=min&&v<=max;
function guidedBridge(call,enabled){
  const reviews=new Map();
  let lease;
  return {
    logout(owner){reviews.delete(owner);if(lease?.owner===owner)lease=null},
    async action(op,b,owner,valid,match){
      check(enabled,'Guided capture is off. Enable ALLOW_GUIDED_REPLAY in the sandbox overlay after provisioning your lab.');
      check(['guided-status','guided-review','guided-start','guided-stop','guided-run','guided-purge','guided-cancel'].includes(op),'Unknown replay action.');
      const s=await call('/api/status'),v=summary(s,true),g=s.guided,x=s.session,m=x?.guided;
      check(valid(),'Sign in again.');
      check(hex(g?.scope)&&g.port===443&&Array.isArray(g.routes)&&g.routes.length&&inRange(g.sample,100),
        'Check the live controller version, guided_replay flag, source port 443, topology review, stateless review and approved routes.');
      const source=hex(b.original)&&match?.(b.original,g.ip);
      const idle=!x||x.state==='purged'&&v.cleanup;
      const active=!idle&&hex(m?.job,32)&&hex(x?.id,32);
      const owns=active&&(!lease||lease.job!==m.job||lease.owner===owner);
      const same=owns&&m.original===b.original&&m.scope===g.scope;
      if(op==='guided-status'){
        const result={source:g.source,sandbox:g.sandbox,ve:g.ve,routes:g.routes,sample:g.sample,
          connected:!!source,idle,cancelled:x?.cancelled===true,busy:v.busy,recovery:v.recovery,failed:v.failed};
        if(!active)return result;
        const issues=new Set(['capture_gaps','no_expected_block_cases','coverage_missing','configuration_drift','behavior_or_security_regression',
          'missing_evidence_or_transport_failure','baseline_or_replay_operation_failed','sandbox_restore_required']);
        return {...result,...v,session:x.id,route:m.route,owner:owns,matched:!!same,
          candidateHash:m.candidate_hash,originalHash:m.original,phase:['baseline','candidate','switching','restoring'].includes(x.phase)?x.phase:'',
          state:['proposed','setting_up','capturing','stopping','cleanup_required','ready','testing'].includes(x.state)?x.state:'unknown',
          captureLeft:x.capture_left,reported:Array.isArray(x.report?.cases),
          issues:[...new Set((x.report?.findings||[]).map(f=>f.code).filter(k=>issues.has(k)))]};
      }
      if(op==='guided-cancel'){
        check(owns&&x.state==='testing'&&b.session===x.id,'Replay session changed.');
      }else check(!v.busy,'Wait for the pending operation to finish.');
      let body;
      if(op==='guided-review'||op==='guided-start'){
        const t=reviews.get(owner);reviews.delete(owner);
        check(idle&&!v.recovery,'Finish cleanup and purge the previous session before starting.');
        check(source,'Open the attached JSON policy from the configured source BIG-IP in this Studio session.');
        check(g.routes.includes(b.route)&&inRange(b.capture_seconds,300,5)&&inRange(b.sample_percent,g.sample)&&inRange(b.max_records,2000),
          'Choose an approved route, 5–300 seconds, 1–2000 requests and an allowed sampling rate.');
        const candidate=workspaceRecord(b.raw);
        const plan={scope:g.scope,source_id:source.policy,original:source.original,candidate_hash:candidate.hash,
          route:b.route,capture_seconds:b.capture_seconds,sample_percent:b.sample_percent,max_records:b.max_records};
        if(op==='guided-review'){
          const ticket=randomUUID();
          reviews.set(owner,{ticket,plan,until:Date.now()+120000});
          return {ticket,source:g.source,ve:g.ve,sandbox:g.sandbox,hash:candidate.hash,name:candidate.doc.policy.name};
        }
        check(t&&t.ticket===b.ticket&&Date.now()<t.until&&b.confirm===g.source&&JSON.stringify(plan)===JSON.stringify(t.plan),
          'The scope, policy or review changed. Review again and type the exact source virtual server.');
        body={...plan,job:randomUUID().replaceAll('-','')};
        lease={owner,job:body.job};
      }else{
        check(owns&&b.session===x.id,'The session changed or belongs to another signed-in operator. Refresh its status.');
        body={session:x.id,job:m.job};
        if(op==='guided-run'){
          check(same&&v.ready&&v.cleanup&&!v.recovery&&v.records>0&&v.gaps===0&&v.retention>=60&&!x.report&&b.confirm===x.id.slice(-8),
            'Verify the session code, source policy, cleanup, coverage and retention before replay.');
          const candidate=workspaceRecord(b.raw);
          check(candidate.hash===m.candidate_hash,'Draft changed after capture review. Restore that draft or start a new capture.');
          body.candidate=render(candidate.doc);
        }
      }
      check(valid(),'Sign in again.');
      const accepted=await call('/api/'+op,body);
      check(accepted.queued===true,'Check controller status before retrying.');
      return {queued:true};
    }
  };
}
