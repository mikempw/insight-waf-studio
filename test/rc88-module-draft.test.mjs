import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {moduleCases,moduleReview,moduleDraft} from '../public/rc88-module-draft.mjs';
import {lookupMcpd} from '../public/rc88-mcpd-index.mjs';
import snapshot from '../public/qualification-data.mjs';
import {createHash} from 'node:crypto';

const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
async function inspect(data){
 worker.result=null;
 await worker.onmessage({data});
 return structuredClone(worker.result);
}
const sha=s=>createHash('sha256').update(s).digest('hex');
const rows=snapshot.rows.filter(r=>['credentials','visibility'].includes(r.reviewAction));
const request=row=>({version:row.version,build:row.build,modules:row.modules,
 base:row.recoveryControl.example.original,change:row.recoveryControl.example.change});

test('19 hidden and credential holds separate original decisions, alternate strict controls and source prerequisites',async()=>{
 assert.equal(rows.length,19);
 const cases=moduleCases();
 assert.deepEqual(cases.map(e=>e.source),rows.map(r=>r.sources[0][1]));
 let accepted=0,external=0,templates=0;
 for(const [i,row] of rows.entries()){
  const source=row.sources[0][1],runs=[];
  const result=await moduleReview(source,async data=>{
   runs.push(data);
   return inspect(data);
  });
  assert.equal(result.source,source);
  assert.equal(result.modules,row.modules);
  assert.equal(result.family,cases[i].family);
  assert.equal(result.blocked,true);
  for(const key of ['eligible','deploymentEnabled','nativeVerified','rollbackVerified'])assert.equal(result[key],false);
  assert.ok(result.required.length>=3&&result.required.every(s=>s.length));
  const alt=result.alternative;
  if(row.validation87.template){
   templates++;
   assert.equal(result.kind,'NEEDS_INPUT');
   assert.equal(alt,null);
   assert.deepEqual(runs,[]);
   assert.match(result.message,/LDAP/);
   assert.match(result.required.join(' '),/revoke/);
   assert.doesNotMatch(JSON.stringify(result),/admin-dn|@EPHEMERAL@|cn=reader|password|\/Common\//i);
   continue;
  }
  assert.equal(result.kind,'ALTERNATIVE');
  assert.equal(alt.modeledRollback,true);
  assert.equal(alt.automaticProvisioning,false);
  assert.equal(alt.eligible,false);
  assert.equal(alt.deploymentEnabled,false);
  assert.notEqual(alt.modules,row.modules);
  assert.equal(alt.change,row.recoveryControl.example.change);
  assert.equal(alt.base,row.recoveryControl.example.provisioned);
  assert.equal(alt.undo,row.recoveryControl.undo);
  assert.deepEqual(runs.map(r=>r.mode),[1,1,9]);
  assert.deepEqual(runs.map(r=>r.base),[row.recoveryControl.example.original,alt.base,alt.base]);
  assert.ok(runs.every(r=>r.change===alt.change&&r.strict===true&&r.network===''));
  assert.equal(runs[2].target,row.version+'\n'+alt.undo);
  const match=lookupMcpd({version:row.version,build:row.build,modules:alt.modules,
   proposalSha256:sha(alt.change),baselineSha256:sha(alt.base)});
  if(alt.recordedAcceptance){
   accepted++;
   assert.equal(match.exact,true);
   assert.equal(match.decision,'ACCEPTED');
   assert.equal(match.rollback,true);
  }else{
   external++;
   assert.equal(match,null);
   assert.equal(alt.reference,'RC.46 URL filter');
  }
  assert.deepEqual(await moduleDraft(request(row),inspect),result);
  if(alt.undo.trimEnd().split('\n').length>1)assert.match(result.required.at(-1),/partial failure/);
 }
 assert.deepEqual([accepted,external,templates],[14,2,3]);
});

test('edits, mismatched baselines and unrecognized sources do not enter the worker',async()=>{
 let runs=0;
 const unexpected=()=>{runs++};
 for(const row of rows.filter(r=>!r.validation87.template)){
  const original=request(row);
  for(const patch of [{change:original.change+' '},{change:original.change.replaceAll('qa_','alt_')},
   {base:original.base+'\n'},{modules:'ltm'},{version:'17.5.1'},{build:'0.0.26'},
   {change:'apm aaa ldap /Common/edited { }'}]){
   assert.equal(await moduleDraft({...original,...patch},unexpected),null);
  }
 }
 assert.equal(await moduleReview('unknown',unexpected),null);
 assert.equal(await moduleDraft(null,unexpected),null);
 assert.equal(runs,0);
});

test('substituted reports, incorrect delete order and missing steps cannot publish alternatives',async()=>{
 const source='ve-verdicts #40';
 const runs=[];
 const accepted=await moduleReview(source,async data=>{
  const r=await inspect(data);
  runs.push(r);
  return r;
 });
 assert.equal(accepted.kind,'ALTERNATIVE');
 for(const patch of [
  r=>r[0].change_report.sha256.proposal='0'.repeat(64),
  r=>r[0].rollback_gate.verified=true,
  r=>r[1].generated_rollback.script+='\n',
  r=>r[1].change_report.sha256.baseline=r[0].change_report.sha256.baseline,
  r=>r[1].change_report.decision='BLOCK',
  r=>r[2].native_verified=true,
  r=>r[2].change_report.sha256.rollback='0'.repeat(64),
  r=>r[2].manual_rollback.residual_objects.push('unexpected'),
  r=>r[2].manual_rollback.steps.pop(),
  r=>r[2].manual_rollback.steps.reverse(),
  r=>r[2].manual_rollback.steps[0].object='gtm pool a /Common/wrong',
  r=>r[2].rollback_gate.source='generated',
  r=>r[2].change_report.rollback.gate.verified=false
 ]){
  const copy=structuredClone(runs);
  patch(copy);
  assert.equal(await moduleReview(source,()=>copy.shift()),null);
 }
 assert.equal(await moduleReview(source,()=>{throw Error('private error')}),null);
});
