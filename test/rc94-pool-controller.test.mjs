import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {priorityDigests} from '../lib/pool-priority-adapter.mjs';
import {deploymentJournal} from '../lib/rc88-deployment-journal.mjs';
import {runIsolatedPool,runQualifiedPool} from '../lib/rc94-pool-controller.mjs';
const hash=text=>createHash('sha256').update(text).digest('hex');
const plan={requestId:'priority',target:'fixture',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,profile:hash('pre'),
 baseline:hash('baseline'),expected:hash('edited'),...priorityDigests,
 postProfile:hash('post'),servicePlan:hash('A-B-A'),adapter:hash('adapter')};
const epoch=hash('epoch');
test('an unqualified operation cannot open either side of the deployment channel',async()=>{
 assert.equal((await runQualifiedPool(plan,{},null)).dispatched,false);
});
for(const fault of ['success','lost','health','stale','denied','inverse'])test('isolated four-tool workflow / '+fault,async t=>{
 const ledger=()=>{
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  return deploymentJournal(db);
 };
 let running=plan.baseline,issued=false,claimed=false;
 const writes=[];
 const device={
  inspect(q){
   const before=running===plan.baseline;
   return {...q,exclusive:true,priority:before?5:15,active:true,settled:true,ready:true,
    license:'GUEST_READY',ha:plan.ha,version:plan.version,build:plan.build,
    running,profile:fault==='stale'?hash('other'):before?plan.profile:plan.postProfile};
  },
  probe(q){
   return {...q,exclusive:true,responses:(q.phase==='changed'?'B':'A').repeat(16),
    failedAttempts:fault==='health'&&q.phase==='changed'?1:0};
  },
  commitIfCurrent(tx){
   assert.ok(claimed&&issued);
   const {before,after,profile,postProfile,digest,command,...binding}=tx;
   writes.push(tx.op);
   if(fault==='inverse'&&tx.op==='inverse')throw Error();
   running=after;
   if(fault==='lost'&&tx.op==='apply')throw Error();
   return {...binding,exclusive:true,serialized:true,settled:true,before,after,profile,postProfile,digest,status:'CONFIRMED'};
  }
 };
 const authority={checkOriginal:()=>true,consumeTrial(){
  assert.equal(issued,false);
  issued=fault!=='denied';
  return issued;
 },claimRehearsal(){assert.ok(issued&&!claimed);return claimed=true}};
 const context={journal:ledger(),serviceJournal:ledger(),authority,device};
 const result=await runIsolatedPool(plan,epoch,Date.now()+60000,context);
 assert.equal(result.status,({success:'REHEARSED',lost:'RECOVERED_FAILURE',health:'RECOVERED_FAILURE',
  stale:'CANCELLED',denied:'CANCELLED',inverse:'QUARANTINED'})[fault]);
 assert.deepEqual(writes,['stale','denied'].includes(fault)?[]:['apply','inverse']);
 assert.equal(result.productionApproved,false);
 await assert.rejects(runIsolatedPool(plan,epoch,Date.now()+60000,context));
});

test('the guest channel binds both digests and rechecks each reversible edit',async()=>{
 const {channel}=await import('./rc94-workflow.mjs');
 const {spawnSync}=await import('node:child_process');
 for(const modules of ['asm,ltm','apm,ltm']){
  const script=channel({modules,running:plan.baseline,boot:plan.baseline});
  assert.ok(script.includes(plan.baseline));
  assert.match(script,/same "\$old" \|\| exit 93\s+pending=yes\s+commit_current "\$old" "\$change" && same "\$new"/);
  assert.match(script,/same "\$new" && batch "\$undo" && same "\$new"/);
  assert.match(script,/trap cleanup EXIT/);
  assert.match(script,/guard_submission && send_line 'submit cli transaction'/);
  assert.match(script,/flock -n 8 && check_lock/);
  assert.ok(!script.includes('tmsh -q -c "$undo"'));
  assert.throws(()=>channel({modules,running:plan.baseline,boot:'bad'}));
  if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 }
});

test('the Studio writer lock rejects contention, reboot, stale state and a standby guest',
 {skip:process.platform!=='linux'},async()=>{
 const {spawnSync}=await import('node:child_process');
 const {readFileSync,mkdtempSync,rmdirSync}=await import('node:fs');
 const {tmpdir}=await import('node:os');
 const path=mkdtempSync(tmpdir()+'/studio94-');
 try{
  const code=readFileSync(new URL('rc94-guard.sh',import.meta.url),'utf8').replaceAll('\r\n','\n')
   .replace('/var/run/insight-studio-priority94','"$directory/lock"')
   .replace('"0:700"','"$(id -u):700"');
  const test=`set -o pipefail
boot=$(sha256sum /proc/sys/kernel/random/boot_id | cut -c1-64)
${code}
check_lock || exit 2
flock -n "$lock" true && exit 3
same(){ [[ "$1" = before ]]; }
tmsh(){
 case "$*" in
  "-q show sys failover") echo "Failover $role";;
  "-q show sys ready") printf 'config yes\\nlicense yes\\nprovision yes\\n';;
  *) return 1;;
 esac
}
role=active
expected=before
guard_submission || exit 4
expected=after
guard_submission && exit 5
expected=before
role=standby
guard_submission && exit 6
role=active
boot=stale
guard_submission && exit 7
exit 0`;
  assert.equal(spawnSync('/bin/bash',[],{input:test,env:{directory:path,PATH:'/usr/bin:/bin'}}).status,0);
 }finally{rmdirSync(path)}
});

test('native and WASM preserve the priority review and refuse an untested listener',
 {skip:process.platform!=='linux'||process.arch!=='x64'},async()=>{
 const {strictPair}=await import('./rc94-workflow.mjs');
 const {priorityBaseline}=await import('../public/rc91-priority-vectors.mjs');
 const {priority}=await import('./rc32-live.mjs');
 const base=priorityBaseline(priority.map(line=>line.replace(/ tag 329[01] /,' ')));
 const pool=base.split('\n').filter(line=>/^ltm (node|pool) /.test(line)).join('\n')+'\n';
 assert.equal((await strictPair(pool)).reason,'PRIORITY_EDIT');
 await assert.rejects(strictPair(base));
});
