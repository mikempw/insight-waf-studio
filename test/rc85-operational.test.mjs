import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import controls from './rc31-operational.json' with {type:'json'};
import {selectCases} from './ve-corpus.mjs';
import {replayBase} from './rc30-coverage.mjs';
import {operationalCorrections} from './rc85-operational.mjs';

const fixtures=selectCases('operational');
const {version,build,provisioned}=controls;
const modules=provisioned.join(',');
const id=f=>[version,build,modules,f.sha256].join('/');
const inputs=new Map(fixtures.map(f=>[id(f),f.text]));
const cases=new Map();
const worker={TextDecoder,TextEncoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
for(const [ordinal,fixture] of fixtures.entries()){
 const key=id(fixture);
 worker.result=null;
 await worker.onmessage({data:{mode:1,strict:true,base:replayBase(key),network:'',change:fixture.text,target:version}});
 const result=worker.result;
 assert.equal(result.native_verified,false);
 cases.set(key,{
  version,build,modules,status:controls.rows[ordinal].status,verdict:result.status,
  rollback:Number(result.rollback_gate.verified&&result.generated_rollback.matches_baseline===true),
  findings:Array.from(result.findings,f=>f.code),guidance:[],
  sources:[['LTM','rc31-operational #'+ordinal]]
 });
}

test('29 operational holds preserve their verdict and link to exact, independently replayed controls',()=>{
 const result=structuredClone(cases);
 assert.equal(operationalCorrections(result,inputs),29);
 assert.equal(operationalCorrections(result,inputs),29);
 const targets=new Set();
 for(const [key,item] of result){
  const {correction,guidance,...original}=item;
  assert.deepEqual({...original,guidance:[]},cases.get(key));
  if(!correction){
   assert.equal(item.verdict,'PASS');
   assert.equal(item.rollback,1);
   continue;
  }
  assert.equal(item.verdict,'REVIEW');
  assert.equal(item.rollback,0);
  assert.equal(guidance.length,1);
  assert.ok(guidance[0].includes(correction.reason));
  const target=fixtures.find(f=>result.get(id(f)).sources[0][1]===correction.reference);
  assert.ok(target);
  targets.add(target.module);
  const before=inputs.get(key).split(' ');
  const after=target.text.split(' ');
  const changed=before.flatMap((value,i)=>value===after[i]?[]:[i]);
  assert.equal(changed.length,1);
  const [index]=changed;
  const field=before[index-1];
  const expected={interval:'5',timeout:'16','min-active-members':'2','rate-limit-dst-mask':'32','rate-limit-src-mask':'32'};
  assert.equal(after[index],expected[field]);
  assert.ok(correction.reason.includes(field));
  assert.ok(correction.reason.includes(expected[field]));
 }
 assert.equal(targets.size,5);
});

test('mismatched context, missing inputs, and failed rollback cannot produce corrective links',()=>{
 for(const patch of [{build:'other'},{modules:'ltm'},{version:'17.5.1.5'},{status:'REJECTED'},{verdict:'REVIEW'},{rollback:0},{sources:[['LTM','']]}]){
  const copy=structuredClone(cases);
  Object.assign(copy.get(id(fixtures.find(f=>f.module==='listener/rate-limit-dst-mask/32'))),patch);
  assert.throws(()=>operationalCorrections(copy,inputs));
  assert.ok([...copy.values()].every(item=>!item.correction));
 }
 for(const fixture of [fixtures[0],fixtures[1]]){
  const altered=new Map(inputs);
  altered.set(id(fixture),fixture.text+'\n');
  assert.throws(()=>operationalCorrections(structuredClone(cases),altered));
  altered.delete(id(fixture));
  assert.throws(()=>operationalCorrections(structuredClone(cases),altered));
 }
});
