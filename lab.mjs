import {spawn} from 'node:child_process';
import {randomBytes,randomInt} from 'node:crypto';
import https from 'node:https';
import {setTimeout as sleep} from 'node:timers/promises';
import {once} from 'node:events';
import {check} from './public/policy.mjs';

// One disposable Rust demo per run. There is no live target or arbitrary proxy.
export async function runDemo(behavior) {
  check(['baseline','block-upload','weaken','wrong-pool'].includes(behavior),'Invalid scenario.');
  const port=randomInt(20000,59000);
  const token=randomBytes(32).toString('hex');
  const binary=process.env.REPLAY_BIN||'./replay/bin/insight-replay-linux-x86_64';
  const child=spawn(binary,['demo',String(port)],{env:{INSIGHT_OPERATOR_TOKEN:token},stdio:['ignore','pipe','pipe']});
  let ready=false, unavailable=false, error='';
  child.on('error',()=>unavailable=true);
  child.stderr.on('data',c=>error+=c.toString().slice(0,300));
  child.stdout.on('data',()=>ready=true);
  const end=Date.now()+30000;
  function running(){
    check(!unavailable && child.exitCode===null && Date.now()<end,
      error.includes('swap')?'Rust Replay requires a Linux host with swap disabled.':'Check the Linux replay binary, host swap and memory limits.');
  }
  function api(path,body) {
    running();
    return new Promise((resolve,reject)=>{
      const data=body?JSON.stringify(body):'';
      // Demo creates an ephemeral CA in memory. Never use this client for a device.
      const req=https.request({hostname:'127.0.0.1',port,path:'/api/'+path,agent:false,rejectUnauthorized:false,
        method:body?'POST':'GET',signal:AbortSignal.timeout(4000),
        headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(data),Authorization:'Bearer '+token}},res=>{
        let buf='';
        res.on('data',chunk=>buf+=chunk);
        res.on('error',reject);
        res.on('end',()=>{
          try {
            check(res.statusCode>=200 && res.statusCode<300,'Replay rejected '+path);
            resolve(JSON.parse(buf));
          } catch(e){reject(e)}
        });
      });
      req.on('error',reject);
      req.end(data);
    });
  }
  async function action(name,body={},extra=()=>true) {
    await api(name,body);
    for(;;){
      await sleep(80);
      const s=await api('status');
      check(s.mode==='demo' && !s.operation.state.startsWith('failed'),'Replay failed during '+name);
      if(!s.busy && extra(s.session)) return s.session;
    }
  }
  try {
    while(!ready){ await sleep(30); running() }
    const proposal={demo_behavior:behavior,required_context:['request_http'],required_tags:['critical','security']};
    await action('ingest');
    await action('create',{capture_seconds:30,ttl_seconds:120,proposal});
    await action('start');
    await action('seed',{},s=>s.records===3);
    const stop=await action('stop');
    check(stop.cleanup_verified,'Cleanup incomplete');
    const test=await action('test',{proposal});
    const done=await action('finalize',{proposal});
    check(done.state==='purged' && done.encrypted_bytes===0 && done.report.verdict===test.report.verdict,
      'Inconsistent comparison or purge');
    return {scenario:behavior,verdict:done.report.verdict,records:stop.records,cleanup:true,purged:true,
      cases:test.report.cases.map(c=>({expect:c.expect,baseline:c.lanes.baseline?.status,candidate:c.lanes.candidate?.status,
        valid:c.lanes.candidate?.valid}))};
  } finally {
    if(child.pid && child.exitCode===null){
      const finished=once(child,'close');
      child.kill('SIGINT');
      const timer=setTimeout(()=>child.kill('SIGKILL'),2500);
      await finished;
      clearTimeout(timer);
    }
  }
}
