import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import controls from './rc31-operational.json' with {type:'json'};
import {selectCases} from './ve-corpus.mjs';
import {replayBase} from './rc30-coverage.mjs';
import {operationalCorrections,operationalRisk} from './rc85-operational.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const fixtures=selectCases('operational');
const {version,build,provisioned}=controls;
const modules=provisioned.join(',');
const id=f=>[version,build,modules,f.sha256].join('/');
const inputs=new Map(fixtures.map(f=>[id(f),f.text]));
const cases=new Map();
const worker={TextDecoder,TextEncoder,atob,postMessage:r=>worker.result=r};
// qualification.mjs builds the historical report with this exact worker.
const archive=readFileSync('test/recorded-rc88/offline-worker.js','utf8').replaceAll('\r\n','\n');
assert.equal(createHash('sha256').update(archive).digest('hex'),'1fd526dae8522c013b47372b7ab92aef2e0112406d75a3388155cd23aa24b60d');
runInNewContext(archive,worker);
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

test('29 archived operational holds preserve their verdict and link to exact, independently replayed controls',()=>{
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

test('active modeled recovery keeps all 29 operational risks blocked and all five corrections separate',async()=>{
 const ctx={TextDecoder,TextEncoder,atob,postMessage:r=>ctx.result=structuredClone(r)};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const counts={};
 for(const f of fixtures){
  const key=id(f),base=replayBase(key),change=f.text,code=operationalRisk(change);
  const old=cases.get(key);
  assert.equal(operationalRisk(change+' '),null);
  assert.equal(old.verdict,code?'REVIEW':'PASS');
  if(code)assert.ok(old.findings.includes(code));
  await ctx.onmessage({data:{mode:1,strict:true,base,network:'',change,target:version}});
  const tx=ctx.result;
  assert.equal(tx.status,'PASS',f.module);
  assert.equal(tx.native_verified,false);
  assert.ok(await boundMergeRecovery(tx,base,change));
  assert.equal(tx.change_report.decision,code?'BLOCK':'REVIEW');
  assert.deepEqual(tx.change_report.factors.map(f=>[f.code,f.points]),
   [...(code?[[code,80]]:[]),['UNTESTED',10]]);
  const label=code??'control';
  counts[label]=(counts[label]??0)+1;
 }
 assert.deepEqual(counts,{control:5,MONITOR_ZERO:2,POOL_PRIORITY_CAPACITY:9,RATE_MASK_SCOPE:18});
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
