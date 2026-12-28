// Attended MCP exercise for two isolated test topologies. The identities are
// test principals only. This module is never shipped in the control service.
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {readFileSync,writeFileSync,statSync,unlinkSync,mkdirSync,rmdirSync} from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import assert from 'node:assert/strict';
import {setup,change,undo} from './rc49-service.mjs';
import {openJournal} from '../lib/execution-journal.mjs';
import {createApprovalInbox} from '../lib/approval-inbox.mjs';
import {poolSession} from '../lib/pool-session.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {labJournal,attendedAuthority} from './rc57-authority.mjs';
import {rehearse} from '../lib/rehearsal.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const read=s=>readFileSync(new URL(s,import.meta.url),'utf8').replaceAll('\r\n','\n');
const scenarios=['reconcile','crash','normal','failure','disconnect','staged','submit'];
const modules={s49:'asm,ltm',s50:'apm,ltm'};
export function script(site){
 assert.ok(Object.hasOwn(modules,site));
 return 'modules='+modules[site]+'\n'+setup()+'\n'+read('rc50-channel.sh');
}
export function trialHttp(args){return http(args,'st94','/')}
function http(args,site,path){
 const input=`import http.client,signal,time
def expired(*_):
 raise TimeoutError()
signal.signal(signal.SIGALRM,expired)
for _ in range(16):
 c=http.client.HTTPConnection("198.18.77.3",80,timeout=2)
 r=None
 result="?"
 started=time.monotonic()
 try:
  signal.setitimer(signal.ITIMER_REAL,2)
  c.request("GET","${path}",headers={"Connection":"close"})
  r=c.getresponse()
  body=r.read(8)
  # A bounded read may return a short body without raising IncompleteRead.
  if r.isclosed() and r.length in (None,0):
   if r.status==200 and body in (b"A",b"B"): result=body.decode()
   elif r.status==503 and body==b"B": result="X"
 except (OSError,http.client.HTTPException): result="?"
 finally:
  signal.setitimer(signal.ITIMER_REAL,0)
  elapsed=time.monotonic()-started
  if r is not None: r.close()
  c.close()
 print(result if elapsed<2 else "?",end="")
`;
 const r=spawnSync('/usr/bin/ssh',[...args,'ip netns exec '+site+'client python3 -'],{input,encoding:'utf8',timeout:40000});
 assert.equal(r.status,0);
 assert.match(r.stdout,/^[ABX?]{16}$/);
 return r.stdout;
}
function strict(dir,base){
 const file=dir+'/baseline-'+randomUUID();
 writeFileSync(file,base,{mode:0o600,flag:'wx'});
 try{
  const r=spawnSync('offline/bin/linux-x86_64/bigip-offline',['transaction',file,'-','--strict','--target','17.5.1.6'],{input:change,encoding:'utf8',timeout:15000});
  const result=JSON.parse(r.stdout);
  console.error('strict',result.status,result.change_report?.decision,result.findings?.map(f=>f.code));
  assert.equal(r.status,0);
  assert.equal(result.status,'PASS');
  assert.equal(result.rollback_gate.verified,true);
  assert.equal(result.generated_rollback.matches_baseline,true);
  assert.equal(result.generated_rollback.script,undo+'\n');
  assert.equal(result.change_report.decision,'READY_FOR_REVIEW');
  return result.generated_rollback.script.trim();
 }finally{unlinkSync(file)}
}
// A separate multiplexed SSH channel runs the fixed edit. Interrupt its
// local client before the exit status arrives. The original channel retains
// the cleanup guard and never infers the outcome from the disconnected one.
// Use the same prompt and staging checks as the pinned verify-only tool.
// Only the fixed lab edit can be submitted. No arbitrary command parameter.
export function interruptionScript(scenario,stamp){
 assert.ok(['staged','submit'].includes(scenario));
 assert.match(stamp,/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/);
 // The multiplexed client may die before the shell EXIT trap runs.
 // Bound the PTY lifetime independently and wait on its inherited lock.
 const stage=read('../offline/src/interactive.sh').replace('coproc LAB { /bin/script',
   'coproc LAB { timeout -k 2 12 /bin/script').replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 8 tmsh -q');
 assert.ok(stage.includes('timeout --foreground -k 1 8 tmsh -q'));
 assert.ok(stage.includes('timeout -k 2 12 /bin/script'));
 const pos=stage.indexOf("    send_line 'submit cli transaction validate-only'");
 assert.ok(pos>0&&stage.slice(0,pos).includes('Command added to the current transaction'));
 return read('../offline/src/probe.sh')+`
unset LC_ALL
[ "$(snapshot)" = '${stamp}' ] || exit 71
exec 8>/var/run/studio-rc52.lock
flock -n 8 || exit 72
${stage.slice(0,pos)}
    echo STAGED
    read -r -t 10 answer && [ "$answer" = PROCEED ] || exit 73
    ${scenario==='submit'?`send_line 'submit cli transaction' || exit 74`:':'}
    echo CUT
    read -r -t 10 ignored
    exit 0
  fi
)
interactive_check '${change}'
`;
}
async function cutTransaction(args,stamp,scenario){
 const channel=spawn('/usr/bin/ssh',[...args,'bash -c '+quote(interruptionScript(scenario,stamp))],{stdio:['pipe','pipe','ignore'],timeout:30000});
 const closed=once(channel,'close');
 const lines=createInterface({input:channel.stdout})[Symbol.asyncIterator]();
 try{
  const line=(await lines.next()).value;console.error('batch ready',line==='STAGED');assert.equal(line,'STAGED');
  channel.stdin.write('PROCEED\n');
  const cut=(await lines.next()).value;console.error('cut point',cut==='CUT');assert.equal(cut,'CUT');
  assert.ok(channel.kill('SIGKILL'));
  assert.equal((await closed)[1],'SIGKILL');
  // Wait for the remote PTY guard to release before inspecting via the
  // surviving session. Never infer commit from the echoed submit line.
  const settled=spawnSync('/usr/bin/ssh',[...args,'flock -w 25 /var/run/studio-rc52.lock true'],{timeout:30000});
  console.error('PTY release',settled.status);assert.equal(settled.status,0);
 }finally{channel.stdin.end()}
}
async function interrupt(args,stamp){
 assert.match(stamp,/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/);
 const cmd=read('../offline/src/probe.sh')+`
unset LC_ALL
[ "$(snapshot)" = '${stamp}' ] || exit 71
tmsh -q -c '${change}' </dev/null >/dev/null 2>&1
rc=$?
echo END_OF_COMMAND
read -r -t 15 ignored
exit "$rc"
`;
 const channel=spawn('/usr/bin/ssh',[...args,'bash -c '+quote(cmd)],{stdio:['pipe','pipe','ignore'],timeout:30000});
 const closed=once(channel,'close');
 const stream=createInterface({input:channel.stdout})[Symbol.asyncIterator]();
 try{
  assert.equal((await stream.next()).value,'END_OF_COMMAND');
  assert.ok(channel.kill('SIGKILL'));
  assert.equal((await closed)[1],'SIGKILL');
 }finally{channel.stdin.end()}
}
async function exercise(args,clientArgs,site,dir,scenario,group){
 assert.ok(scenarios.includes(scenario)&&Object.hasOwn(modules,site));
 assert.match(dir,/^\/tmp\/[a-zA-Z0-9_.-]+$/);
 const st=statSync(dir);
 assert.ok(st.isDirectory()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const reconcile=scenario==='reconcile';
 const crash=reconcile||scenario==='crash';
 const recovery=reconcile?await import('./rc56-recovery.mjs'):null;
 const db=labJournal();
 const authority=attendedAuthority();
 assert.ok(authority.recoveryKeys);
 if(reconcile)assert.ok(authority.readFence&&authority.issueFence,'Independent recovery coordinator required');
 const journal=openJournal(db,authority);
 const target=sha(args.at(-1).split('@').at(-1)),program=script(site);
 const reservation='/tmp/studio-rc50-'+target;
 if(journal.pending().some(r=>r.target===target)){
  journal.close();
  throw Error("Existing incident blocks this target");
 }
 mkdirSync(reservation,{mode:0o700});
 const proc=spawn('/usr/bin/ssh',[...args,'bash -c '+quote(program)],{stdio:['pipe','pipe','inherit'],timeout:450000});
 const closed=once(proc,'close');
 proc.stdin.on('error',()=>{});
 const lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
 const next=async()=>{const r=await lines.next();assert.ok(!r.done,'Incomplete VE reply');return r.value};
 const ask=async verb=>{proc.stdin.write(verb+'\n');return next()};
 let closing=false;
 try{
  const initial=await next();
  assert.match(initial,/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/);
  const header=await next();
  assert.match(header,/^PLAN 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){5}$/);
  const [,version,build,level,ha,baseline,ltm,net,expected,after]=header.split(' ');
  const exportHash=await next();
  const base=Buffer.from(await next(),'base64').toString('utf8');
  assert.equal(sha(base),exportHash);
  assert.equal(await next(),'READY');
  const inverse=strict(dir,base);
  const at=Date.now();
  const profileOf=(running,scoped,network)=>sha(JSON.stringify([target,version,build,level,ha,modules[site],running,scoped,network]));
  const path=scenario==='failure'?'/rc49-health':'/';
  const plan={requestId:randomUUID(),target,author:'fixture-operator',operation:'ltm.pool.modify',version,build,ha,
   baseline,expected,profile:profileOf(baseline,ltm,net),postProfile:profileOf(expected,after,net),
   proposal:sha(change),inverse:sha(inverse),servicePlan:sha(JSON.stringify([site,exportHash,path,'A','B','A',16])),
   adapter:sha(JSON.stringify([program,...['rc50-journal.mjs','rc57-authority.mjs','../lib/recovery-custody.mjs','../lib/pool-session.mjs',
    '../lib/approval-inbox.mjs','../lib/execution-journal.mjs','../lib/recovery-proof.mjs',...(reconcile?['rc56-recovery.mjs']:[]),'../lib/rehearsal.mjs',
    '../lib/rc47-readiness.mjs',...(crash?['rc52-supervisor.mjs','rc52-worker.mjs']:[])].map(read)])),probeCount:16};
  const scope=readinessScope(plan);
  const proof={...plan,scope,at,expires:at+300000,strict:true,rollback:true,unresolved:0,
   fullBaseline:baseline,validationOnly:true,deploymentApproved:false,reviewRequired:false,
   risk:'READY_FOR_REVIEW',state:'verified',native:'NATIVE_PASS',agreement:'BOTH_PASS',rehearsed:true,unchanged:true};
  const samples={};
  let disconnected=false;
  const transport={
   async inspect(){
    const raw=await ask('INSPECT');
    assert.match(raw,/^STATE 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/);
    const [,,,,,running,scoped,network]=raw.split(' ');
    return {version,build,ha,active:true,ready:true,settled:true,running,profile:profileOf(running,scoped,network)};
   },
   async probe(phase){
    const sample=http(clientArgs,site,path);
    samples[phase]=sample;
    const passed=[...sample].filter(x=>x===(phase==='changed'?'B':'A')).length;
    return {servicePlan:plan.servicePlan,status:passed===16?'PASS':'FAIL',required:16,passed,failedAttempts:16-passed};
   },
   async apply(before,digest){
    assert.equal(before,baseline);assert.equal(digest,sha(change));
    if(['staged','submit','disconnect'].includes(scenario)){
     assert.equal(await ask('ARM'),'ARMED');
     const stamp=header.split(' ').slice(1,8).join(' ');
     if(scenario==='disconnect')await interrupt(args,stamp);
     else await cutTransaction(args,stamp,scenario);
     disconnected=true;
     throw Error('Edit channel disconnected');
    }
    assert.equal(await ask('APPLY'),'APPLIED');
    return {status:'CONFIRMED'};
   },
   async inverse(before,digest){
    assert.equal(before,expected);assert.equal(digest,sha(inverse));
    assert.equal(await ask('INVERSE'),'REVERTED');
    return {status:'CONFIRMED'};
   }
  };
  const session=poolSession(plan,transport,{journal});
  const inbox=createApprovalInbox({journal});
  const author={user:plan.author,role:'operator'};
  assert.equal(inbox.submit(author,plan,proof),scope);
  inbox.approve({user:'fixture-reviewer',role:'admin'},{scope});
  const job={...inbox.take(author,scope),session,recoveryKeys:authority.recoveryKeys};
  let outcome=crash?await (await import('./rc52-supervisor.mjs')).crashTrial(job,transport,db):group?await group(job,async()=>{
   const view=await ask('INSPECT');
   assert.equal(view,['STATE',version,build,level,ha,expected,after,net].join(' '));
   const live=http(clientArgs,site,path);
   assert.equal(live,'B'.repeat(16));
   return live;
  }):await rehearse(job);
  if(reconcile){
   assert.equal(outcome.status,'QUARANTINED');
   // Separate read channels. Never rely on the function that ran the edit
   // to supply the final recovery evidence.
   const observe=async()=>{
    const readback=read('../offline/src/probe.sh')+`
unset LC_ALL
set -e
[ "$(snapshot)" = '${header.split(' ').slice(1,8).join(' ')}' ]
tmsh -q show sys ready|awk '$2=="yes"{yes[$1]++}END{exit !(yes["config"]==1&&yes["license"]==1&&yes["provision"]==1)}'
tmsh -q show sys mcp-state|grep -q 'full-config-load-succeed'
tmsh -q show sys failover|grep -q '^Failover active'
echo MATCH
`;
    const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input:readback,encoding:'utf8',timeout:20000});
    assert.equal(r.status,0);
    assert.equal(r.stdout.trim(),'MATCH');
    return {version,build,ha,active:true,ready:true,settled:true,running:baseline,profile:plan.profile};
   };
   outcome=await recovery.confirmRecovery(plan,db,authority,observe,()=>transport.probe('rechecked'));
  }
  const events=journal.history(scope).map(e=>e.event);
  console.error(outcome.status,samples,events);
  assert.equal(outcome.status,crash&&!reconcile?'QUARANTINED':scenario==='normal'&&!group?.expectFailure?'REHEARSED':'RECOVERED_FAILURE');
  assert.equal(samples.baseline,'A'.repeat(16));
  assert.equal(samples.restored,'A'.repeat(16));
  console.error('transport interrupted',disconnected);assert.equal(disconnected,['staged','submit','disconnect'].includes(scenario));
  assert.equal(samples.changed,disconnected?undefined:(crash||scenario==='normal'?'B':'X').repeat(16));
  assert.deepEqual(events,crash?['APPROVED','STARTED','APPLYING','QUARANTINED',...(reconcile?['RECOVERY_CONFIRMED','RECOVERED_FAILURE']:[])]:['APPROVED','STARTED','APPLYING',...(scenario==='staged'||scenario==='submit'&&!events.includes('APPLIED')?[]:['APPLIED']),...(scenario==='normal'?['PROBED']:[]),'RESTORING','RESTORED',outcome.status==='REHEARSED'?'VERIFIED':'RECOVERED_FAILURE']);
  closing=true;
  assert.equal(await ask('CLOSE'),'RESTORED');
  assert.equal((await closed)[0],0);
  rmdirSync(reservation);
  return {result:crash?'HOLD':'OBSERVED',rows:[{version,build,modules:modules[site],scenario,samples,events,restored:true,
   result:outcome.status,approval:'fixture-only',deploymentEnabled:false}]};
 }finally{
  if(!closing)proc.stdin.end();
  const [status]=await closed;
  console.error('VE exit',status);
  journal.close();
 }
}

export {exercise};

// Both fixture setups and checks must succeed before opening the canary.
// Keep the first reservation until the second has verified its own recovery.
export async function pair(first,second,client,dir,fault){
 assert.notEqual(first.at(-1),second.at(-1));
 const prepared=Promise.withResolvers(),completed=Promise.withResolvers();
 const order=[];
 const follower=exercise(second,client,'s50',dir,fault?'failure':'normal',job=>{
  prepared.resolve(job);
  return completed.promise;
 });
 follower.catch(e=>prepared.reject(e));
 const lead=async(job,check)=>{
  const peer=await prepared.promise;
  const result=await rehearse({...job,holdpoint:async()=>{
   order.push('CANARY_HEALTHY');
   await check();
   order.push('EXPAND');
   const outcome=await rehearse(peer);
   completed.resolve(outcome);
   assert.ok(['REHEARSED','RECOVERED_FAILURE'].includes(outcome.status));
   order.push('FOLLOWER_RESTORED');
   await check();
   order.push('CANARY_RECHECKED');
   return outcome.status==='REHEARSED';
  }});
  assert.ok(['REHEARSED','RECOVERED_FAILURE'].includes(result.status));
  order.push('CANARY_RESTORED');
  return result;
 };
 lead.expectFailure=fault;
 const leader=exercise(first,client,'s49',dir,'normal',lead);
 completed.promise.catch(()=>{});
 prepared.promise.catch(()=>{});
 leader.finally(()=>completed.reject(Error('Expansion withheld'))).catch(()=>{});
 const both=await Promise.allSettled([leader,follower]);
 for(const r of both)if(r.status==='rejected')throw r.reason;
 assert.deepEqual(order,['CANARY_HEALTHY','EXPAND','FOLLOWER_RESTORED','CANARY_RECHECKED','CANARY_RESTORED']);
 return {result:'OBSERVED',rows:[{order,fault,devices:both.flatMap(r=>r.value.rows),deploymentEnabled:false}]};
}
