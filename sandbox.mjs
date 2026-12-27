// Bridge to one operator-provisioned Insight Replay controller. The browser
// never supplies hosts, credentials, traffic, patch paths or arbitrary bodies.
import {validateFor} from './compatibility.mjs';
import {violationNames} from './public/catalog.mjs';
import {signals} from './public/comparison.mjs';
import {workspaceRecord,render} from './fleet.mjs';
import https from 'node:https';
import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {check,proposal} from './public/policy.mjs';

// A legacy feature flag cannot authorize a live device change, even
// when Studio is connected to a controller from an earlier release.
export function requireReplayScope(path,body){
  const reads=['/api/status','/api/snapshots'];
  const controls=['/api/ve-preview','/api/guided-preflight','/api/guided-stop',
    '/api/guided-recover','/api/guided-emergency','/api/guided-purge','/api/guided-cancel'];
  check((!body&&reads.includes(path))||(body&&controls.includes(path))||
    (path==='/api/ve-apply'&&body?.state==='recover'),
    'Live Replay changes are disabled. Use preview or recover the interrupted session.');
}
export function controller(env){
  if(!env.REPLAY_CONTROLLER)return null;
  const url=new URL(env.REPLAY_CONTROLLER);
  check(url.protocol==='https:'&&url.pathname==='/'&&!url.search&&!url.hash&&!url.username&&!url.password&&(env.TOKEN_FILE||env.STUDIO_AUTH_FILE),'Use a fixed HTTPS controller origin and operator token file.');
  const ca=readFileSync(env.REPLAY_CA_FILE);
  const tokenFile=env.REPLAY_TOKEN_FILE;
  check(tokenFile&&tokenFile!==env.TOKEN_FILE,'Use a separate Replay token file.');
  return bridge((path,body)=>new Promise((resolve,reject)=>{
    requireReplayScope(path,body);
    const secret=readFileSync(tokenFile,'utf8').trim();
    check(/^[!-~]{32,512}$/.test(secret),'Check the Replay token file.');
    const data=body?Buffer.from(JSON.stringify(body)):null;
    const synchronous=['/api/guided-preflight','/api/ve-preview'].includes(path);
    const req=https.request(url,{path,agent:false,ca,rejectUnauthorized:true,minVersion:'TLSv1.2',
      method:data?'POST':'GET',signal:AbortSignal.timeout(synchronous?90000:8000),
      headers:{Authorization:'Bearer '+secret,'Content-Type':'application/json','Content-Length':data?.length||0}},
      res=>{
        let size=0;
        const chunks=[];
        res.on('error',reject);
        res.on('data',chunk=>{
          size+=chunk.length;
          if(size>4*1024*1024)res.destroy(Error('Controller status exceeds 4 MiB.'));
          else chunks.push(chunk);
        });
        res.on('end',()=>{
          try{
            check(res.statusCode===(data&&!synchronous?202:200),'Check controller access, TLS and session state.');
            resolve(JSON.parse(Buffer.concat(chunks)));
          }catch{reject(Error('Controller request failed. Check controller status before retrying.'))}
        });
      });
    req.on('error',()=>reject(Error('Controller unavailable. Verify TLS and check controller state before retrying.')));
    req.end(data);
  }),false,url.host,env.ALLOW_GUIDED_REPLAY==='yes',env.ALLOW_VE_PROVISIONING==='yes',true);
}
function summary(s,live=false){
  check(s?.mode==='live' && s.production_applied===false,'Expected the configured isolated Replay controller in live mode.');
  const x=s.session,r=x?.report;
  const count=n=>Number.isSafeInteger(n)&&n>=0?n:null;
  const restored=r?.sandbox_restored===true;
  const verified=(lane,expected)=>lane?.valid===true&&(!live||(
    (expected==='block'&&lane.decision==='block'&&lane.receipt_count===0||
      expected==='allow'&&lane.decision==='allow'&&lane.receipt_count===1)&&
    Number.isInteger(lane.status)&&lane.status>=200&&lane.status<=599&&
    (lane.signals===undefined||Array.isArray(lane.signals)&&!lane.signals.length)));
  // The regular status endpoint sees guided sessions too. Never promote
  // a controller verdict above the evidence for either lane or cleanup.
  const complete=s.busy===false&&s.operation?.state==='complete'&&s.recovery_required===false&&restored&&
    (!live||s.source_journal===false&&x?.state==='ready'&&!x.cancelled&&
      (r.findings===undefined||Array.isArray(r.findings)&&r.findings.length===0))&&
    r?.production_applied===false&&x?.cleanup_verified===true&&x?.capture_gaps===0&&x.records>0&&
    Array.isArray(r.cases)&&r.cases.length===x.records&&r.cases.every(c=>verified(c?.lanes?.baseline,c?.expect)&&verified(c?.lanes?.candidate,c?.expect));
  const verdict=r?.verdict==='FAIL'?'FAIL':complete&&r.verdict==='PASS'?'PASS':'INCONCLUSIVE';
  const status=lane=>({
    ...(Array.isArray(lane?.signals)?{signals:Object.keys(signals).filter(k=>lane.signals.includes(k))}:{}),
    ...(Array.isArray(lane?.violations)&&lane.violations.length<=4&&lane.violations.every(code=>violationNames.includes(code))?
      {violations:[...new Set(lane.violations)].sort()}:{}),
    valid:lane?.valid===true,status:count(lane?.status),
    decision:lane?.decision==='block'&&lane.receipt_count===0?'block':
      (live?lane?.decision==='allow':lane?.decision!=='block')&&lane?.receipt_count===1?'allow':'unknown'});
  return {busy:s.busy===true,recovery:s.recovery_required!==false,restored,verdict,
    cases:(Array.isArray(r?.cases)?r.cases:[]).slice(0,live?2000:100).map((c,i)=>({id:i+1,expected:['block','allow'].includes(c?.expect)?c.expect:'unknown',baseline:status(c?.lanes?.baseline),candidate:status(c?.lanes?.candidate)})),
    ready:x?.state==='ready',cleanup:x?.cleanup_verified===true,records:count(x?.records),gaps:count(x?.capture_gaps),
    retention:count(x?.seconds_left),failed:String(s.operation?.state).startsWith('failed')};
}
export function bridge(call,writes=false,host='sandbox',guided=false,provision=false,restricted=false){
  const setup=veBridge(call,provision,restricted);
  const wizard=guidedBridge(call,guided,restricted);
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
    async requireTest(owner,hash,profiles=[]){
      check(!inFlight,'Wait for the current controller operation.');
      return wizard.requireTest(owner,hash,profiles);
    },
    logout(owner){tickets.delete(owner);wizard.logout(owner);setup.logout(owner)},
    async action(op,b,owner,valid,match){
      if(restricted&&['guided-start','guided-run','test'].includes(op))requireReplayScope('/api/'+op,{});
      if(op.startsWith('guided-')||op.startsWith('ve-')){
        check(!inFlight,'Another controller request is pending.');
        inFlight=true;
        try{return await (op.startsWith('ve-')?setup:wizard).action(op,b,owner,valid,match)}finally{inFlight=false}
      }
      if(op==='status'){
        const status=await call('/api/status');
        check(valid(),'Sign in again.');
        return {...summary(status,restricted),host,writes};
      }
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
const validSample=(n,max)=>Number.isFinite(n)&&n>=0.001&&n<=max&&Math.abs(n*1000-Math.round(n*1000))<1e-7;
const gates=['privacy','review','controller','recovery','network','rules','ha','policy','isolation','parity','load','capacity'];
function readiness(r){
  check(hex(r?.fingerprint)&&gates.every(k=>typeof r.checks?.[k]==='boolean'),
    'The controller did not supply all readiness checks. Install Replay 0.15 and verify device access.');
  const checks=Object.fromEntries(gates.map(k=>[k,r.checks[k]]));
  const number=n=>Number.isSafeInteger(n)&&n>=0?n:null;
  const load=v=>Array.isArray(v)&&v.length===2&&v.every(n=>number(n)!==null&&n<=100)?v:null;
  const e=r.estimate;
  const estimate=e?Object.fromEntries(['peak','rps','kbps','cap','mbps','records','seconds','sample','limit'].map(k=>[k,number(e[k])])):null;
  if(estimate){estimate.connections=e.connections===true;estimate.sample=validSample(e.sample,100)?e.sample:null}
  const source=load(r.source),sandbox=load(r.sandbox);
  const ok=r.ok===true&&Object.values(checks).every(Boolean)&&!!source&&!!sandbox&&e?.safe===true&&
    inRange(r.cpu,95)&&inRange(r.memory,95)&&Object.values(estimate).every(n=>n!==null);
  return {checks,ok,estimate,source,sandbox,cpu:number(r.cpu),memory:number(r.memory)};
}
function guidedBridge(call,enabled,restricted){
  const reviews=new Map();
  let lease;
  return {
    async requireTest(owner,hash,profiles){
      const s=await call('/api/status'),x=s.session;
      const proof=lease?.pass;
      check(profiles.every(p=>lease?.software&&p.version===lease.software.version&&p.build===lease.software.build&&p.schema===lease.software.schema),
        'Staging targets must match the reviewed sandbox version, build and policy schema.');
      check(enabled&&proof&&lease.owner===owner&&proof.hash===hash&&proof.until>Date.now()&&
        s.mode==='live'&&s.production_applied===false&&s.busy===false&&s.recovery_required===false&&
        s.operation?.state==='complete'&&s.source_journal===false&&x?.state==='purged'&&
        x.id===proof.session&&x.guided?.job===lease.job&&x.guided?.candidate_hash===hash&&
        x.guided?.scope===s.guided?.scope&&x.cleanup_verified===true&&x.records===0&&x.encrypted_bytes===0&&
        x.report?.verdict==='PASS'&&!x.cancelled,
        'Run this draft on the sandbox in this session, review a PASS and verify purge within 30 minutes before staging.');
    },
    logout(owner){reviews.delete(owner);if(lease?.owner===owner)lease=null},
    async action(op,b,owner,valid,match){
      check(enabled,'Guided capture is off. Enable ALLOW_GUIDED_REPLAY in the sandbox overlay after provisioning your lab.');
      check(['guided-status','guided-review','guided-start','guided-stop','guided-run','guided-purge','guided-cancel','guided-emergency','guided-recover'].includes(op),'Unknown replay action.');
      const s=await call('/api/status'),v=summary(s,true),g=s.guided,x=s.session,m=x?.guided;
      check(valid(),'Sign in again.');
      check(hex(g?.scope)&&g.port===443&&Array.isArray(g.routes)&&g.routes.length&&inRange(g.sample,100),
        'Check the live controller version, guided_replay flag, source port 443, topology review, stateless review and approved routes.');
      const source=hex(b.original)&&match?.(b.original,g.ip);
      const idle=!x||x.state==='purged'&&v.cleanup;
      const active=!idle&&hex(m?.job,32)&&hex(x?.id,32);
      const owns=active&&(!lease||lease.job!==m.job||lease.owner===owner);
      const pending=hex(s.pending_job,32)&&s.busy===true&&(!lease||lease.owner===owner&&lease.job===s.pending_job);
      const same=owns&&m.original===b.original&&m.scope===g.scope;
      if(op==='guided-status'){
        const result={...(restricted?{previewOnly:true}:{}),source:g.source,sandbox:g.sandbox,ve:g.ve,routes:g.routes,sample:g.sample,
          pending:!!pending,sourceJournal:s.source_journal===true,
          reason:['safety_limit','export_limit','emergency','memory_limit','case_limit'].includes(x?.stop_reason)?x.stop_reason:'',
          connected:!!source,idle,cancelled:x?.cancelled===true&&!pending,busy:v.busy,recovery:v.recovery,failed:v.failed};
        if(!active)return result;
        if(lease?.owner===owner&&lease.job===m.job&&same&&v.ready&&v.verdict==='PASS'&&!x.cancelled&&
           m.candidate_hash===lease.hash&&m.original===lease.original&&s.source_journal===false){
          lease.pass??={session:x.id,hash:lease.hash,until:Date.now()+1800000};
        }
        const issues=new Set(['capture_gaps','no_expected_block_cases','coverage_missing','configuration_drift','behavior_or_security_regression',
          'missing_evidence_or_transport_failure','baseline_or_replay_operation_failed','sandbox_restore_required']);
        return {...result,...v,session:x.id,route:m.route,owner:owns,matched:!!same,
          candidateHash:m.candidate_hash,originalHash:m.original,phase:['baseline','candidate','switching','restoring'].includes(x.phase)?x.phase:'',
          state:['proposed','setting_up','capturing','stopping','cleanup_required','ready','testing'].includes(x.state)?x.state:'unknown',
          captureLeft:x.capture_left,reported:Array.isArray(x.report?.cases),
          issues:[...new Set((Array.isArray(x.report?.findings)?x.report.findings:[]).map(f=>f?.code).filter(k=>issues.has(k)))]};
      }
      if(op==='guided-emergency'||op==='guided-recover'){
        let payload;
        if(op==='guided-emergency'){
          check(pending||owns&&b.session===x.id,'Replay changed. Refresh before requesting a stop.');
          payload={job:pending?s.pending_job:m.job};
        }else{
          check(!v.busy&&idle&&s.source_journal===true&&b.confirm===g.source,'Confirm the interrupted source virtual.');
          payload={scope:g.scope};
        }
        check((await call('/api/'+op,payload)).queued===true,'Check controller status.');
        return {queued:true};
      }
      if(op==='guided-cancel'){
        check(owns&&x.state==='testing'&&b.session===x.id,'Replay session changed.');
      }else check(!v.busy,'Wait for the pending operation to finish.');
      let body;
      if(op==='guided-review'||op==='guided-start'){
        const t=reviews.get(owner);reviews.delete(owner);
        check(idle&&!v.recovery,'Finish cleanup and purge the previous session before starting.');
        check(source,'Open the attached JSON policy from the configured source BIG-IP in this Studio session.');
        check(g.routes.includes(b.route)&&inRange(b.capture_seconds,300,5)&&validSample(b.sample_percent,g.sample)&&inRange(b.max_records,2000),
          'Choose an approved route, 5–300 seconds, 1–2000 requests and an allowed sampling rate.');
        const candidate=workspaceRecord(b.raw);
        const plan={scope:g.scope,source_id:source.policy,original:source.original,candidate_hash:candidate.hash,
          route:b.route,capture_seconds:b.capture_seconds,sample_percent:b.sample_percent,max_records:b.max_records};
        if(op==='guided-review'){
          const report=await call('/api/guided-preflight',plan);
          const assessment=readiness(report);
          if(assessment.ok){
            assessment.software=validateFor(candidate.doc,report.software);
            check(['manual-pair','standalone'].includes(report.topology?.mode),'Install Replay 0.15 for topology checks.');
            assessment.topology=report.topology.mode;
          }
          check(valid()&&match(plan.original,g.ip)?.policy===plan.source_id,'Reconnect the source and review again.');
          const result={assessment,source:g.source,ve:g.ve,sandbox:g.sandbox,hash:candidate.hash,name:candidate.doc.policy.name};
          if(restricted)return {...result,previewOnly:true};
          if(!assessment.ok)return result;
          const ticket=randomUUID();
          reviews.set(owner,{ticket,plan,software:assessment.software,fingerprint:report.fingerprint,until:Date.now()+120000});
          return {...result,ticket};
        }
        check(t&&t.ticket===b.ticket&&Date.now()<t.until&&b.confirm===g.source&&JSON.stringify(plan)===JSON.stringify(t.plan),
          'The scope, policy or review changed. Review again and type the exact source virtual server.');
        body={...plan,fingerprint:t.fingerprint,job:randomUUID().replaceAll('-','')};
        lease={owner,job:body.job,software:t.software,hash:plan.candidate_hash,original:plan.original};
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

// A review authorizes exactly one operation against the controller's local registration.
function veBridge(call,enabled,restricted){
  const plans=new Map();
  return {
    logout(owner){plans.delete(owner)},
    async action(op,b,owner,valid){
      check(enabled,'Sandbox setup is off. Ask your administrator to enable ALLOW_VE_PROVISIONING in the sandbox overlay.');
      check(['ve-preview','ve-status','ve-apply'].includes(op),'Unknown setup action.');
      const prior=plans.get(owner);
      if(op!=='ve-status')plans.delete(owner);
      const status=await call('/api/status'),view=summary(status);
      check(valid(),'Sign in again.');
      if(op==='ve-status'){
        const phase=status.operation?.state;
        return {busy:view.busy,failed:view.failed,phase:typeof phase==='string'&&/^ve_(recheck|cleanup|verify|create_([1-9]|1[0-2]))$/.test(phase)?phase:''};
      }
      check(status.busy===false&&!view.recovery&&status.source_journal===false&&
        (!status.session||status.session.state==='purged'&&view.cleanup),
        'Finish any active replay and resolve pending cleanup in Replay status and recovery.');
      if(op==='ve-apply'){
        check(prior&&prior.until>Date.now()&&prior.ticket===b.ticket&&prior.confirm===b.confirm,
          'Preview again and type the exact VE hostname. Confirmation expires after two minutes.');
        const {state,fingerprint,confirm}=prior;
        const result=await call('/api/ve-apply',{state,fingerprint,confirm});
        check(result?.queued===true,'Setup status unknown. Check the sandbox again.');
        return {queued:true};
      }
      const r=await call('/api/ve-preview',{});
      check(valid(),'Sign in again.');
      if(r?.state==='blocked')return {state:'blocked',code:['disabled','review','config','device','capacity','parity','network','tls','conflict'].includes(r.code)?r.code:'config'};
      const endpoint=str=>typeof str==='string'&&/^[0-9.]{7,15}:[0-9]{1,5}$/.test(str);
      check(['create','recover','ready'].includes(r?.state)&&hex(r.fingerprint)&&
        typeof r.hostname==='string'&&/^[A-Za-z0-9.-]{1,253}$/.test(r.hostname)&&endpoint(r.vip)&&endpoint(r.simulator)&&
        Array.isArray(r.objects)&&r.objects.length===12&&r.objects.every(o=>
          ['virtual','virtual-address','pool','node','profile/client-ssl','profile/server-ssl','rule'].includes(o?.type)&&
          typeof o.name==='string'&&/^\/Common\/[\w.-]{1,255}$/.test(o.name)&&typeof o.exists==='boolean'&&
          (r.state==='recover'||o.exists===(r.state==='ready'))),'Unexpected setup plan. Check the Replay controller version.');
      const {state,hostname,vip,simulator}=r;
      const out={state,hostname,vip,simulator,objects:r.objects.map(({type,name,exists})=>({type,name,exists}))};
      if(restricted&&state==='create')return {...out,previewOnly:true};
      if(state!=='ready'){
        out.ticket=randomUUID();
        plans.set(owner,{state,fingerprint:r.fingerprint,confirm:hostname,ticket:out.ticket,until:Date.now()+120000});
      }
      return out;
    }
  };
}
