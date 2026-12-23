import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {verifiedAlternative,warningExamples} from '../public/verified-alternatives.mjs';

const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
const base='sys global-settings { hostname lab.example.invalid }\n';
const retained=base+'ltm node /Common/retained_rc88 { address 192.0.2.241 }\n';
async function replay(change,undo,baseline=base){
 context.result=null;
 await context.onmessage({data:{mode:undo?9:1,strict:true,base:baseline,change,network:'',
  target:'17.5.1.6'+(undo?'\n'+undo:'')}});
 return context.result;
}
const keys=['ltm/Pool monitor','ltm/Create pool','ltm/Create virtual server','asm/Policy attachment'];
const inputs=keys.flatMap(warningExamples);
test('every missing inverse operation blocks rollback and the complete fix restores an unrelated populated baseline',async()=>{
 let missing=0;
 const targets=new Set();
 for(const {text,index} of inputs){
  const original=await replay(text);
  const alt=await verifiedAlternative(text,original,replay);
  assert.equal(alt.source,index);
  targets.add(alt.destination);
  const commands=alt.undo.trimEnd().split('\n');
  assert.equal(alt.objectCount,commands.length);
  assert.match(commands[0],/^delete ltm virtual /);
  for(let i=0;i<commands.length;i++){
   const partial=commands.filter((_,j)=>i!==j).join('\n')+'\n';
   const rejected=await replay(alt.candidate,partial,retained);
   assert.equal(rejected.forward_status,'PASS');
   assert.equal(rejected.rollback_gate.verified,false);
   assert.equal(rejected.rollback_gate.status,'BLOCKED');
   assert.equal(rejected.change_report.decision,'BLOCK');
   assert.notEqual(rejected.status,'PASS');
   missing++;
  }
  const unrelated=await replay(alt.candidate,alt.undo+'delete ltm node /Common/retained_rc88\n',retained);
  assert.equal(unrelated.rollback_gate.verified,false);
  assert.equal(unrelated.change_report.decision,'BLOCK');
  const wrongOrder=await replay(alt.candidate,commands.toReversed().join('\n')+'\n',retained);
  assert.equal(wrongOrder.rollback_gate.verified,false);
  const fixed=await replay(alt.candidate,alt.undo,retained);
  assert.equal(fixed.status,'PASS');
  assert.equal(fixed.rollback_gate.verified,true);
  assert.equal(fixed.rollback_gate.source,'supplied');
  assert.equal(fixed.manual_rollback.matches_baseline,true);
  assert.equal(fixed.generated_rollback.script,alt.undo);
  assert.equal(fixed.native_verified,false);
  assert.notEqual(fixed.change_report.sha256.baseline,original.change_report.sha256.baseline);
 }
 assert.equal(inputs.length,47);
 assert.equal(targets.size,22);
 assert.equal(missing,228);
});

test('each comparison explains which behavior still needs sandbox testing',async()=>{
 const behaviors=new Map();
 for(const {text} of inputs){
  const {behavior,candidate}=await verifiedAlternative(text,await replay(text),replay);
  const expected=candidate.includes('interval 5 timeout 16')?'monitor timing':
   candidate.includes('min-active-members 2')?'active priority group':
   candidate.includes('rate-limit-src-mask 32')?'per-source counters':
   candidate.includes('rate-limit-dst-mask 32')?'per-destination grouping':
   candidate.includes('blocking-mode enabled')?'Blocking is enabled':
   candidate.includes('blocking-mode disabled')?'Blocking stays disabled':'effective blocking mode';
  assert.ok(behavior.includes(expected),behavior);
  behaviors.set(expected,(behaviors.get(expected)??0)+1);
 }
 assert.deepEqual(Object.fromEntries(behaviors),{
  'monitor timing':2,'active priority group':9,'per-source counters':9,'per-destination grouping':9,
  'Blocking is enabled':8,'Blocking stays disabled':8,'effective blocking mode':2
 });
});

test('mismatched object sets, contexts, gate states and truncated warnings cannot expose an alternative',async()=>{
 for(const key of keys){
  const [{text}]=warningExamples(key);
  const original=await replay(text);
  const alt=await verifiedAlternative(text,original,replay);
  const passing=await replay(alt.candidate);
  const both=[
   r=>r.finding_count++,r=>r.changes.pop(),r=>r.changes[0].action='modify',
   r=>r.changes[0].object=r.changes[1].object,r=>r.changes[0].object='ltm node /Common/unrelated',
   r=>r.change_report.sha256.network='0'.repeat(64),r=>r.manual_rollback.status='PASS'
  ];
  for(const edit of [...both,r=>r.forward_status='PASS',r=>r.generated_rollback.status='PASS',
   r=>r.rollback_gate.status='VERIFIED',r=>r.change_report.sha256.rollback='1'.repeat(64),r=>r.findings[0].level='FAIL']){
   const changed=structuredClone(original);
   edit(changed);
   assert.equal(await verifiedAlternative(text,changed,()=>assert.fail('unexpected candidate check')),null);
  }
  for(const edit of [...both,r=>r.generated_rollback.command_count++,r=>r.change_report.sha256.rollback='0'.repeat(64)]){
   const changed=structuredClone(passing);
   edit(changed);
   assert.equal(await verifiedAlternative(text,original,async()=>changed),null);
  }
  assert.equal(await verifiedAlternative(text,original,c=>replay(c,undefined,retained)),null);
 }
});
