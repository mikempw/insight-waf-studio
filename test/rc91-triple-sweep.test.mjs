import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {selectCases} from './ve-corpus.mjs';
import {tripleCases} from './rc91-triples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {sweepCases,duplicateBlocked,tripleSweep} from '../scripts/rc91-triple-sweep.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
test('816 unordered triples cover all 153 pairs and include each available independent fault',async()=>{
 const rows=await sweepCases();
 const refs=rows.filter(r=>!r.fault),controls=rows.filter(r=>r.fault);
 assert.deepEqual([refs.length,controls.length],[816,1531]);
 const groups=new Map(refs.map(r=>[r.group,r]));
 const usage=new Map(),edges=new Map(),faults=new Map();
 const add=(map,k)=>map.set(k,(map.get(k)??0)+1);
 const key=value=>value.split('+').sort().join('+');
 const unique=new Set();
 for(const row of refs){
  const names=row.group.split('+');
  assert.equal(names.length,3);
  assert.equal(new Set(names).size,3);
  assert.equal(row.ids.length,3);
  unique.add(key(row.group));
  for(const [i,a] of names.entries()){
   add(usage,a);
   for(const b of names.slice(i+1))add(edges,key(a+'+'+b));
  }
 }
 assert.equal(unique.size,816);
 assert.equal(usage.size,18);
 assert.equal(edges.size,153);
 assert.ok([...usage.values()].every(n=>n===136));
 assert.ok([...edges.values()].every(n=>n===16));
 for(const row of rows){
  assert.equal(hash(row.change),row.sha256);
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.ids));
 }
 const signatures=new Set();
 for(const {group,ids,fault,duplicate} of controls){
  const good=groups.get(group).ids;
  add(faults,fault);
  if(fault==='missing-tls'){
   assert.deepEqual(ids,[...good,1089]);
  }else{
   const changed=group.split('+').filter((_,i)=>ids[i]!==good[i]);
   assert.deepEqual(changed,[fault]);
  }
  assert.equal(duplicate,group.split('+').includes('ltm')&&fault==='irules');
  signatures.add(key(group)+'/'+fault);
 }
 assert.equal(signatures.size,1531);
 assert.equal(faults.get('missing-tls'),35);
 faults.delete('missing-tls');
 assert.equal(faults.size,11);
 assert.ok([...faults.values()].every(n=>n===136));
 assert.equal(rows.filter(r=>r.duplicate).length,16);
 // Compare labels only. Different declaration orders have different byte
 // digests. None of the synthetic results inherits a device observation.
 const catalog=Array.from({length:7},(_,part)=>selectCases('rc88-full-asm-'+part)).flat();
 for(const {module} of tripleCases(catalog)){
  const [group,stage]=module.split('/');
  assert.ok(unique.has(key(group)));
  if(stage!=='forward'){
   const family=stage.replace(/^control-/,'').replace(/-\d+$/,'');
   assert.ok(signatures.has(key(group)+'/'+family));
  }
 }
});

test('null output counts only when strict WASM identifies the expected duplicate virtual',async()=>{
 const row=(await sweepCases()).find(r=>r.duplicate);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 await ctx.onmessage({data:{mode:1,strict:true,network:'',target:'17.5.1.6',
  base:modeledBaseline('asm,ltm'),change:row.change}});
 const tx=structuredClone(ctx.result);
 assert.equal(duplicateBlocked(row,tx,null),true);
 for(const predict of [undefined,{},false,{result:{prediction:'UNKNOWN'}}])
  assert.equal(duplicateBlocked(row,tx,predict),false);
 for(const edit of [t=>t.status='FAIL',t=>t.findings[0].line--,t=>t.findings[0].message='unrelated',
  t=>t.findings[0].source='baseline',t=>t.findings[0].code='OTHER',t=>t.findings.push(t.findings[0]),
  t=>t.changes.push({}),t=>t.rollback_gate={verified:true},t=>t.native_verified=true]){
  const bad=structuredClone(tx);
  edit(bad);
  assert.equal(duplicateBlocked(row,bad,null),false);
 }
 for(const patch of [{duplicate:false},{fault:'ltm'},{change:row.change.replace('rc91_web','different')}])
  assert.equal(duplicateBlocked({...row,...patch},tx,null),false);
});

test('both strict and prediction workers preserve blocks in the complete synthetic sweep',{timeout:120000},async()=>{
 const result=await tripleSweep();
 assert.equal(result.source,'SYNTHETIC_OFFLINE');
 assert.equal(result.deviceObservations,0);
 assert.equal(result.nativeComparisons,0);
 assert.equal(result.total,4694);
 assert.equal(result.blocked,true);
 for(const k of ['nativeVerified','eligible','rollbackVerified','deploymentEnabled'])assert.equal(result[k],false);
 const totals={references:816,adverse:1531,rejectionRisk:1515,strictFail:1515,duplicateBlocked:16};
 assert.deepEqual(result.profiles,[
  {...totals,modules:'asm,ltm',advisory:696,strictPass:120,passWithRiskBlock:36},
  {...totals,modules:'apm,ltm',advisory:711,strictPass:105,passWithRiskBlock:85}
 ]);
 assert.equal(result.digest,'c7e8dd2a0d7a3f078ea51bb7e3045e55758da51b8572dd383bfc28ba16d2e360');
 assert.doesNotMatch(JSON.stringify(result),/\/Common\/|192\.0\.2\.|198\.51\.100\./);
 await assert.rejects(sweepCases([]));
 await assert.rejects(tripleSweep('custom'));
});
