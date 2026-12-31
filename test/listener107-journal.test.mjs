// Synthetic journal-only checks. No SSH, credentials, controller home, DNS
// queries, live writes or test receipts. Children use one private temp DB.
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {hash} from '../lib/live-verify.mjs';
import {listenerJournal107,listenerBatch107} from '../lib/listener107-journal.mjs';
import {planJournal} from '../lib/plan-journal.mjs';
import {listenerVectors} from './listener107-survey.mjs';

const positions=[0,1,2,3,2,1,0];
const phases=['NETWORK','FALLBACK','LISTEN','UNLISTEN','UNFALLBACK','UNNETWORK'];
const image=n=>hash('synthetic snapshot '+n);
const binding={grant:hash('grant'),target:hash('target'),actor:hash('actor'),boot:hash('boot'),baseline:image(0)};
function init(path=':memory:'){
 const db=new DatabaseSync(path),j=listenerJournal107(db);
 return {db,j,id:j.create(binding)};
}
function apply(j,id,phase){
 const i=phases.indexOf(phase);
 const token=j.prepare(id,binding,phase,image(positions[i]));
 assert.match(token,/^[a-f0-9]{64}$/);
 return j.confirm(id,binding,token,image(positions[i+1]));
}
function temporary(run){
 const dir=mkdtempSync(join(tmpdir(),'listener107-journal-'));
 try{run(join(dir,'trial.sqlite'))}finally{rmSync(dir,{recursive:true,force:true})}
}

test('the six fixed phase digests match the actual forward and reverse commands byte-for-byte',()=>{
 const {commands,undo}=listenerVectors().at(-1);
 const lines=[...commands,...undo];
 phases.forEach((phase,i)=>assert.equal(listenerBatch107(phase),hash(lines.slice(2*i,2*i+2).join('\n'))));
 for(const other of ['LIVE','listen','LISTEN ','__proto__',undefined])assert.throws(()=>listenerBatch107(other));
 assert.throws(()=>listenerBatch107('LISTEN','override'));
});

for(const depth of [0,1,2,3])test('rollback only the confirmed prefix of length '+depth+' and hold until settlement',()=>{
 const {db,j,id}=init();
 try{
  assert.deepEqual(j.inspect(id),{state:'CONFIRMED',depth:0,current:image(0),pending:null,next:'NETWORK',reverse:null});
  for(let i=0;i<depth;i++){
   const report=apply(j,id,phases[i]);
   assert.equal(report.depth,i+1);
   assert.equal(report.current,image(i+1));
   assert.equal(report.reverse,phases[5-i]);
   assert.equal(report.next,i===2?null:phases[i+1]);
  }
  assert.throws(()=>j.settle(id,binding,image(0)));
  if(!depth)j.reconcile(id,binding,image(0));
  for(let n=depth;n>0;n--){
   assert.throws(()=>j.prepare(id,binding,'UNNETWORK ',image(n)));
   const report=apply(j,id,phases[6-n]);
   assert.equal(report.depth,n-1);
   assert.equal(report.current,image(n-1));
   assert.equal(report.next,null);
   assert.throws(()=>j.prepare(id,binding,phases[n-1],image(n-1)));
  }
  assert.equal(j.inspect(id).state,'AWAITING_CLEANUP');
  assert.equal(planJournal(db).current(binding.target).stage,'RESTORING');
  assert.throws(()=>j.settle(id,binding,image(1)));
  assert.equal(j.settle(id,binding,image(0)).state,'RESTORED');
  assert.equal(planJournal(db).current(binding.target),undefined);
  assert.throws(()=>j.prepare(id,binding,'NETWORK',image(0)));
  assert.throws(()=>j.reconcile(id,binding,image(0)));
  assert.throws(()=>j.settle(id,binding,image(0)));
  assert.throws(()=>j.create(binding),/LISTENER_CONSUMED/);
  assert.throws(()=>j.create({...binding,target:hash('other')}),/LISTENER_CONSUMED/);
  assert.notEqual(j.create({...binding,grant:hash('new')}),id);
  assert.deepEqual(db.prepare('SELECT stage FROM history WHERE id=? ORDER BY rowid').all(id).map(r=>r.stage),
   ['DISPATCHING','RESTORING','RESTORED']);
 }finally{db.close()}
});

test('every intent is durable uncertainty before any new phase, wrong actor, target, grant, boot or baseline cannot advance',()=>{
 const {db,j,id}=init();
 try{
  assert.throws(()=>j.create({...binding,permitted:true}));
  assert.throws(()=>j.create({...binding,grant:'invalid'}));
  assert.throws(()=>j.prepare(id,binding,'FALLBACK',image(0)));
  assert.throws(()=>j.prepare(id,binding,'NETWORK',image(1)));
  const token=j.prepare(id,binding,'NETWORK',image(0));
  const pending={state:'UNCERTAIN',depth:0,current:image(0),pending:'NETWORK',next:null,reverse:null};
  assert.deepEqual(j.inspect(id),pending);
  assert.ok(!db.prepare('SELECT entry FROM listener107_events WHERE id=?').get(id).entry.includes(token));
  for(const field of Object.keys(binding)){
   const wrong={...binding,[field]:hash('wrong')};
   assert.throws(()=>j.confirm(id,wrong,token,image(1)),/LISTENER_BINDING/);
   assert.throws(()=>j.uncertain(id,wrong,token),/LISTENER_BINDING/);
   assert.throws(()=>j.reconcile(id,wrong,image(0)),/LISTENER_BINDING/);
  }
  for(const phase of phases)assert.throws(()=>j.prepare(id,binding,phase,image(0)));
  assert.throws(()=>j.confirm(id,binding,hash('wrong token'),image(1)));
  assert.throws(()=>j.confirm(id,binding,token,image(1),'another'));
  assert.deepEqual(j.uncertain(id,binding,token),pending);
  assert.throws(()=>j.confirm(id,binding,token,image(1)));
  assert.throws(()=>j.reconcile(id,binding,image(1)));
  assert.deepEqual(j.inspect(id),pending);
  assert.equal(j.reconcile(id,binding,image(0)).state,'AWAITING_CLEANUP');
  assert.throws(()=>j.prepare(id,binding,'NETWORK',image(0)));
 }finally{db.close()}
});

test('a wrong or unchanged post-image consumes the token and cannot be corrected by resubmission',()=>{
 for(const n of [0,1,2,3,4,5]){
  const {db,j,id}=init();
  try{
   for(const phase of phases.slice(0,n))apply(j,id,phase);
   const before=image(positions[n]),target=image(positions[n+1]),phase=phases[n];
   const token=j.prepare(id,binding,phase,before);
   assert.throws(()=>j.confirm(id,binding,token,n<3?before:hash('drift')),/LISTENER_DRIFT/);
   assert.throws(()=>j.confirm(id,binding,token,target),/LISTENER_TOKEN/);
   assert.equal(j.inspect(id).state,'UNCERTAIN');
   assert.throws(()=>j.reconcile(id,binding,hash('drift')));
  }finally{db.close()}
 }
});

test('concurrent controllers share the existing target lock and cannot reuse tokens or overlap a prior plan',()=>{
 temporary(path=>{
  const {db,j,id}=init(path),peer=new DatabaseSync(path);
  try{
   const other=listenerJournal107(peer),plan=planJournal(peer);
   const token=j.prepare(id,binding,'NETWORK',image(0));
   assert.throws(()=>other.create({...binding,grant:hash('different')}),/PENDING/);
   assert.throws(()=>plan.issue({target:binding.target,kind:'wizard-v1'}),/PENDING/);
   assert.throws(()=>other.prepare(id,binding,'NETWORK',image(0)),/LISTENER_RECOVERY_ONLY/);
   assert.throws(()=>other.confirm(id,binding,token,image(1)),/LISTENER_TOKEN/);
   assert.equal(other.reconcile(id,binding,image(0)).state,'AWAITING_CLEANUP');
   assert.throws(()=>j.confirm(id,binding,token,image(1)));
   j.settle(id,binding,image(0));
   const receipt=plan.issue({target:binding.target,kind:'wizard-v1'});
   plan.move(receipt,'REVIEWED','DISPATCHING');
   assert.throws(()=>j.create({...binding,grant:hash('reissued')}),/PENDING/);
  }finally{peer.close();db.close()}
 });
});

test('corruption, truncated events, substituted grant, changed history head or weakened durability block all progress',()=>{
 for(const sql of [
  "UPDATE listener107_events SET entry='{}' WHERE seq=1",
  "UPDATE listener107_events SET digest='bad' WHERE seq=2",
  'DELETE FROM listener107_events WHERE seq=1',
  'DELETE FROM listener107_events WHERE seq=2',
  "UPDATE listener107_grants SET grant_digest='bad'",
  "UPDATE changes SET target='bad'",
  "UPDATE changes SET stage='RESTORED'",
  "UPDATE changes SET plan=json_set(plan,'$.head','bad')",
  'PRAGMA synchronous=OFF'
 ]){
  const {db,j,id}=init();
  try{
   apply(j,id,'NETWORK');
   db.exec(sql);
   assert.throws(()=>j.inspect(id),undefined,sql);
   assert.throws(()=>j.prepare(id,binding,'FALLBACK',image(1)),undefined,sql);
  }finally{db.close()}
 }
});

// Process exits are intentional. SQLite recovery must handle an unclosed
// connection, including interruption inside the event + ledger transaction.
function crash(path,phase,cut){
 const module=new URL('../lib/listener107-journal.mjs',import.meta.url).href;
 const i=phases.indexOf(phase);
 const src=[
  "import {DatabaseSync} from 'node:sqlite';",
  'import {listenerJournal107} from '+JSON.stringify(module)+';',
  'const db=new DatabaseSync('+JSON.stringify(path)+'),j=listenerJournal107(db);',
  "import {writeSync} from 'node:fs';",
  'const b='+JSON.stringify(binding)+',id=j.create(b);writeSync(1,id);',
  ...phases.slice(0,i).map((earlier,n)=>
   'j.confirm(id,b,j.prepare(id,b,'+JSON.stringify(earlier)+','+JSON.stringify(image(positions[n]))+'),'+JSON.stringify(image(positions[n+1]))+');'),
  'const phase='+JSON.stringify(phase)+',before='+JSON.stringify(image(positions[i]))+',after='+JSON.stringify(image(positions[i+1]))+';',
  "db.function('stop_process',()=>process.exit(91));",
  'function stopDuringWrite(){db.exec("CREATE TEMP TRIGGER stop_early AFTER INSERT ON listener107_events BEGIN SELECT stop_process(); END")} ',
  cut==='preparing'?'stopDuringWrite();':'',
  'const token=j.prepare(id,b,phase,before);',
  cut==='prepared'?'process.exit(91);':'',
  cut==='confirming'?'stopDuringWrite();':'',
  'j.confirm(id,b,token,after);',
  cut==='confirmed'?'process.exit(91);':'',
  'process.exit(92)'
 ].join('\n');
 const child=spawnSync(process.execPath,['--input-type=module','--eval',src],
  {timeout:10000,encoding:'utf8',windowsHide:true});
 assert.ifError(child.error);
 assert.equal(child.status,91,child.stderr);
 assert.match(child.stdout,/^[0-9a-f]{64}$/);
 return child.stdout;
}
for(const [i,phase] of phases.entries())test(phase+' cold restart at each write boundary only recognizes known checkpoints',()=>{
 for(const cut of ['preparing','prepared','confirming','confirmed'])temporary(path=>{
  const id=crash(path,phase,cut);
  const opened=new DatabaseSync(path);
  try{
   const restored=listenerJournal107(opened),pending=['prepared','confirming'].includes(cut);
   const observed=restored.inspect(id);
   const depth=positions[i+(cut==='confirmed'?1:0)];
   assert.equal(observed.depth,depth);
   assert.equal(observed.current,image(depth));
   assert.equal(observed.pending,pending?phase:null);
   if(observed.next)assert.throws(()=>restored.prepare(id,binding,observed.next,image(depth)),/LISTENER_RECOVERY_ONLY/);
   if(pending){
    assert.equal(observed.state,'UNCERTAIN');
    assert.throws(()=>restored.prepare(id,binding,phase,image(depth)));
    if(i<3)assert.throws(()=>restored.reconcile(id,binding,image(depth+1)),/LISTENER_DRIFT/);
   }
   assert.throws(()=>restored.reconcile(id,binding,hash('unknown state')),/LISTENER_DRIFT/);
   assert.deepEqual(restored.inspect(id),observed);
   const known=depth-(pending&&i>=3&&cut==='confirming'?1:0);
   const recovery=restored.reconcile(id,binding,image(known));
   assert.equal(recovery.depth,known);
   assert.equal(recovery.next,null);
   assert.equal(recovery.state,known?'RECOVERY_ONLY':'AWAITING_CLEANUP');
   for(let n=known;n>0;n--)apply(restored,id,phases[6-n]);
   assert.equal(restored.settle(id,binding,image(0)).state,'RESTORED');
  }finally{opened.close()}
 });
});

test('a file-backed controller requires a durable SQLite rollback journal',()=>{
 temporary(path=>{
  const {db,j,id}=init(path);
  try{
   db.exec('PRAGMA journal_mode=MEMORY');
   assert.throws(()=>j.prepare(id,binding,'NETWORK',image(0)),/LISTENER_DURABILITY/);
   db.exec('PRAGMA journal_mode=DELETE');
   assert.equal(j.inspect(id).pending,null);
  }finally{db.close()}
 });
});
