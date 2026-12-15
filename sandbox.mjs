// Bridge to one operator-provisioned Insight Replay controller. The browser
// never supplies hosts, credentials, traffic, patch paths or arbitrary bodies.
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
  }),env.ALLOW_SANDBOX_TEST==='yes',url.host);
}
function summary(s){
  check(s?.mode==='live' && s.production_applied===false,'Expected the configured isolated Replay controller in live mode.');
  const x=s.session,r=x?.report;
  const count=n=>Number.isSafeInteger(n)&&n>=0?n:null;
  const restored=r?.sandbox_restored===true;
  const complete=!s.busy&&s.operation?.state==='complete'&&s.recovery_required===false&&restored&&
    r?.production_applied===false&&x?.cleanup_verified===true&&x?.capture_gaps===0&&x.records>0&&
    Array.isArray(r.cases)&&r.cases.length===x.records&&r.cases.every(c=>c?.lanes?.baseline?.valid===true&&c?.lanes?.candidate?.valid===true);
  const verdict=r?.verdict==='FAIL'?'FAIL':complete&&r.verdict==='PASS'?'PASS':'INCONCLUSIVE';
  const status=lane=>({valid:lane?.valid===true,status:count(lane?.status)});
  return {busy:s.busy===true,recovery:s.recovery_required!==false,restored,verdict,
    cases:(Array.isArray(r?.cases)?r.cases:[]).slice(0,100).map((c,i)=>({id:i+1,baseline:status(c?.lanes?.baseline),candidate:status(c?.lanes?.candidate)})),
    ready:x?.state==='ready',cleanup:x?.cleanup_verified===true,records:count(x?.records),gaps:count(x?.capture_gaps),
    retention:count(x?.seconds_left),failed:String(s.operation?.state).startsWith('failed')};
}
export function bridge(call,writes=false,host='sandbox'){
  const tickets=new Map();
  let inFlight=false;
  async function plan(mode){
    check(writes,'Sandbox test operations are disabled by the administrator.');
    check(['blocking','transparent'].includes(mode),'Select a sandbox enforcement mode.');
    const s=await call('/api/status'),x=s.session;
    const view=summary(s);
    check(s.busy===false&&!view.failed&&!view.recovery&&view.ready&&view.cleanup&&view.records>0&&view.gaps===0&&view.retention>=60&&
      typeof x.id==='string'&&/^[a-z0-9-]{8,80}$/i.test(x.id),'Prepare a ready capture with verified cleanup, no gaps and at least 60 seconds remaining. Check controller recovery status.');
    const snapshot=await call('/api/snapshots');
    const patch=proposal({policy:{enforcementMode:mode}},snapshot);
    return {session:x.id,records:x.records,patch};
  }
  return {
    logout(owner){tickets.delete(owner)},
    async action(op,b,owner,valid){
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
