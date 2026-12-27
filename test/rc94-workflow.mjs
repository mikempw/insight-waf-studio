// Private test driver for the two enrolled VEs. The guest keeps a cleanup
// trap armed through the entire MCP session, including a broken client pipe.
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {recoveryProgram,change,undo} from './rc49-service.mjs';
import {trialHttp} from './rc50-journal.mjs';
import {inspect} from './rc91-transaction-replay.mjs';
import {sha} from '../lib/rc88-saved-config.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {priorityDigests} from '../lib/pool-priority-adapter.mjs';
import {runIsolatedPool} from '../lib/rc94-pool-controller.mjs';

const check=x=>{if(!x)throw Error('Isolated workflow incomplete')};
const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
export function channel(ref){
 const guarded=recoveryProgram(ref.modules,ref.running);
 const suffix=read('rc49-service.sh');
 check(guarded.endsWith(suffix));
 check(typeof ref.boot==='string'&&/^[a-f0-9]{64}$/.test(ref.boot));
 // Reuse the same exact PTY prompt and echo checks as validate-only.
 // Only the isolated channel can submit after rechecking the expected image.
 const stage=read('../offline/src/interactive.sh');
 const validate=stage.indexOf("    send_line 'submit cli transaction validate-only'");
 check(validate>0);
 const begin=stage.indexOf("    send_line 'delete cli transaction'",validate);
 const end=stage.indexOf('  read_prompt && [[ "$prompt" = "$normal" ]]',begin);
 check(begin>validate&&end>begin);
 const submit=stage.slice(0,begin)
  .replace('interactive_check() (','commit_priority() (\n  (( $# == 1 )) || exit 1')
  .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q')+
  "    guard_submission && send_line 'submit cli transaction' || exit 1\n  fi\n"+stage.slice(end);
 check(submit.includes('commit_priority()')&&submit.includes('timeout --foreground')&&submit.includes('timeout -k 2 35'));
 const session=(guarded.slice(0,-suffix.length)+read('rc50-channel.sh'))
  .replace('  ARM)\n   same "$old" || exit 93\n   pending=yes\n   echo ARMED;;\n','')
  .replace('echo READY\nwhile','expected="$new"; if guard_submission; then exit 89; fi\necho READY\nphase=start\nwhile')
  .replace('  APPLY)\n','  APPLY)\n   [[ "$phase" = start ]] || exit 93\n   phase=applied\n')
  .replace('  INVERSE)\n','  INVERSE)\n   [[ "$phase" = applied ]] || exit 95\n   phase=finished\n')
  .replace('tmsh -q -c "$change"','commit_current "$old" "$change"')
  .replaceAll('tmsh -q -c "$undo"','commit_current "$new" "$undo"');
 check(session.split('commit_current').length===4&&!session.includes('  ARM)')&&session.includes('phase=start'));
 return ['boot='+ref.boot,read('rc94-guard.sh'),submit,'(',session,')'].join('\n');
}
export async function strictPair(base){
 const verify=async rollback=>{
  const wasm=await inspect(base,change,rollback);
  const r=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{env:{},timeout:10000,
   input:JSON.stringify({operation:'verify',mode:'transaction',base,change,rollback,target:'17.5.1.6',strict:true})});
  check(!r.error&&same(JSON.parse(r.stdout),wasm));
  return wasm;
 };
 const forward=await verify();
 check(forward.status==='PASS'&&forward.rollback_gate.verified===true&&
  forward.generated_rollback.script===undo+'\n'&&forward.change_report.decision==='REVIEW'&&
  forward.change_report.coverage_gaps===0&&forward.change_report.finding_count===0&&
  same(forward.change_report.factors.map(f=>f.code),['PRIORITY_EDIT']));
 const exact=await verify(undo),bad=await verify(undo.replace('group 5','group 10'));
 check(exact.status==='PASS'&&exact.manual_rollback.matches_baseline&&bad.status==='FAIL'&&!bad.rollback_gate.verified);
 return {rust:'PASS',wasm:'PASS',wrongInverse:'FAIL',decision:'REVIEW',reason:'PRIORITY_EDIT'};
}

export async function workflow({guest,client,ref,confirm,requestId,epoch,adapter,journal,serviceJournal,authorize,scenario,stage=()=>{}}){
 check(['clean','lost-ack'].includes(scenario));
 await confirm();
 stage('setup');
 const proc=spawn('/usr/bin/ssh',[...guest,'/bin/bash -c '+quote(channel(ref))],
  {stdio:['pipe','pipe','ignore'],timeout:430000});
 const closed=once(proc,'close');
 proc.stdin.on('error',()=>{});
 const lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
 const next=async()=>{const line=await lines.next();check(!line.done);return line.value};
 const ask=async verb=>{proc.stdin.write(verb+'\n');return next()};
 let finished=false;
 try{
  const initial=await next();
  check(/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/.test(initial)&&initial.split(' ')[5]===ref.running);
  stage('baseline');
  const header=await next();
  check(/^PLAN 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){5}$/.test(header));
  const [,version,build,level,ha,baseline,ltm,network,expected,after]=header.split(' ');
  const exportHash=await next(),base=Buffer.from(await next(),'base64').toString('utf8');
  check(sha(base)===exportHash&&await next()==='READY');
  stage('native');
  const offline=await strictPair(base);
  stage('offline');
  const {target,modules}=ref;
  const profile=(full,scope)=>sha(JSON.stringify([target,version,build,level,ha,modules,full,scope,network]));
  const plan={requestId,target,author:'studio-operator',operation:'ltm.pool.modify',version,build,ha,baseline,expected,
   profile:profile(baseline,ltm),postProfile:profile(expected,after),...priorityDigests,adapter,
   servicePlan:sha(JSON.stringify([exportHash,'A','B','A',16])),probeCount:16};
  const scope=readinessScope(plan);
  check(scope);
  const expires=Date.now()+240000;
  const authority=authorize(plan,scope,epoch,expires);
  const calls=[],samples={};
  const device={
   async inspect(q){
    await confirm();
    stage(q.op);
    calls.push(q.op);
    const actual=await ask('INSPECT');
    const before=actual==='STATE '+[version,build,level,ha,baseline,ltm,network].join(' ');
    check(before||actual==='STATE '+[version,build,level,ha,expected,after,network].join(' '));
    return {...q,ready:true,active:true,settled:true,exclusive:true,license:'GUEST_READY',
     ha,version,build,priority:before?5:15,running:before?baseline:expected,profile:before?plan.profile:plan.postProfile};
   },
   async probe(q){
    await confirm();
    stage(q.phase);
    calls.push(q.phase);
    const responses=trialHttp(client);
    samples[q.phase]=responses;
    return {...q,exclusive:true,responses,failedAttempts:[...responses].filter(c=>c!==(q.phase==='changed'?'B':'A')).length};
   },
   async commitIfCurrent(tx){
    await confirm();
    const {before,after,profile,postProfile,digest,command,...binding}=tx;
    const forward=tx.op==='apply';
    check(tx.epoch===epoch&&tx.scope===scope&&tx.expires>Date.now()&&command===(forward?change:undo)&&sha(command)===digest);
    check(authority.checkOriginal(target,scope,epoch,tx.op)&&!calls.includes(tx.op));
    stage(tx.op);
    calls.push(tx.op);
    const response=await ask(forward?'APPLY':'INVERSE');
    check(response===(forward?'APPLIED':'REVERTED'));
    stage(forward?'commitConfirmed':'inverseConfirmed');
    if(forward&&scenario==='lost-ack')throw Error('Injected lost acknowledgement after real commit');
    return {...binding,exclusive:true,serialized:true,settled:true,before,after,profile,postProfile,digest,status:'CONFIRMED'};
   }
  };
  const result=await runIsolatedPool(plan,epoch,expires,{authority,journal,serviceJournal,device});
  stage(result.status);
  check(result.state==='RECOVERED'&&result.status===(scenario==='clean'?'REHEARSED':'RECOVERED_FAILURE'));
  check(calls.filter(x=>x==='apply').length===1&&calls.filter(x=>x==='inverse').length===1);
  check(await ask('CLOSE')==='RESTORED');
  proc.stdin.end();
  const [status]=await closed;
  check(status===0);
  stage('cleanup');
  finished=true;
  return {scenario,modules,version,build,offline,status:result.status,journals:result.state,
   calls,samples,cleanup:true,transaction:'TMSH_PTY',writerLock:'STUDIO',productionApproved:false};
 }finally{
  if(!finished){proc.stdin.end();await closed}
 }
}
