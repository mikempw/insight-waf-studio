// Local replay only. Read the existing placeholder declarations in memory.
// Never fill a credential, materialize a file, or print a declaration on error.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {parts,profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {lookupMcpd} from '../public/rc88-mcpd-index.mjs';
import {compareNames} from '../public/rc88-name-comparison.mjs';
import catalog from '../public/rc88-review-catalog-data.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {structuralCandidate,rehearseStructure} from '../public/rc91-structural-inverse.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {buildPair} from '../public/rc91-pair-builder.mjs';
import {pairs} from '../public/rc91-pair-templates.mjs';

const version='17.5.1.6',build='0.0.25',slot='@EPHEMERAL@';
const hash=s=>createHash('sha256').update(s).digest('hex');
function worker(file){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.answer=r};
 runInNewContext(readFileSync('public/'+file,'utf8'),ctx);
 return async(data)=>{
  ctx.answer=null;
  await ctx.onmessage({data});
  const result=structuredClone(ctx.answer);
  ctx.answer=null;
  return result;
 };
}
const strict=worker('offline-worker.js'),prediction=worker('rc88-native-worker.js');
const run=(base,change,undo)=>strict({base,change,strict:true,network:'',mode:undo?9:1,
 target:undo?version+'\n'+undo:version});
const query=(base,change,modules)=>({modules,version,build,proposalSha256:hash(change),baselineSha256:hash(base)});

function noBindingDetails(...reports){
 // Use a boolean assertion. Failure diagnostics must never echo report bodies.
 assert.ok(!/@EPHEMERAL@|\[REDACTED\]|admin-encrypted-password|admin-dn|cn=[^\s,]+,dc=/i.test(JSON.stringify(reports)),
  'LDAP binding details leaked into a report');
}
function held(value){
 assert.ok(value.blocked&&!value.eligible);
 for(const key of ['nativeVerified','rollbackVerified','deploymentEnabled'])assert.equal(value[key],false);
}
function blocked(tx){
 assert.equal(tx.native_verified,false);
 assert.equal(tx.change_report.decision,'BLOCK');
 assert.equal(tx.rollback_gate.required,true);
 assert.equal(tx.rollback_gate.verified,false);
 assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
 noBindingDetails(tx);
}

// The missing pool remains invalid even when the bind value changes.
// A strict failure must never acquire an advisory or an exact bind result.
function assertPoolFailure(tx,pred,advisory){
 assert.equal(tx.status,'FAIL');
 assert.ok(tx.findings.some(f=>f.code==='LDAP_POOL_SELECTION'&&f.level==='FAIL'));
 assert.equal(pred.result.prediction,'REJECTION_RISK');
 assert.equal(pred.result.code,'STRICT_FAILURE');
 assert.ok(advisory===null);
}

await prepareFull();
const fixtures=[];
for(const part of parts){
 const rows=selectCases('rc88-full-asm-'+part);
 const selected=rows.map((r,index)=>({...r,index})).filter(r=>r.text.includes('apm aaa ldap ')||r.text.includes(slot));
 if(!selected.length)continue;
 const receipt=await readObservation(part);
 assert.ok(receipt.unchanged&&receipt.validationOnly&&!receipt.deploymentEnabled);
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 for(const {text:change,index,sha256} of selected){
  assert.equal(hash(change),sha256);
  assert.ok(change.includes('apm aaa ldap '));
  const template=change.includes(slot);
  assert.equal(change.includes('admin-encrypted-password'),template);
  for(const [i,modules] of profiles.entries()){
   const base=modeledBaseline(modules),ref=matrixLookup(query(base,change,modules));
   const [exit,outcome,...codes]=receipt.reports[i][index];
   assert.equal(ref.native,outcome);
   assert.equal(exit,outcome==='ACCEPTED'?0:1);
   assert.deepEqual(ref.codes,codes);
   assert.equal(ref.template,template);
   fixtures.push({part,index,modules,base,change,ref,template});
  }
 }
}
const templates=fixtures.filter(r=>r.template);

test('catalog withholds LDAP declarations and the separate historical APM + ASM observation remains a template',async()=>{
 const entries=catalog.filter(r=>r.template);
 assert.equal(entries.length,templates.length);
 for(const {ref,modules,change} of templates){
  const matches=entries.filter(r=>r.modules===modules&&r.sha256===hash(change));
  assert.equal(matches.length,1);
  assert.ok(matches[0].text===null);
  assert.equal(matches[0].native,ref.native);
  noBindingDetails(matches[0]);
 }
 const {change}=templates.find(r=>r.part===0);
 const modules='apm,asm,ltm',base=modeledBaseline(modules);
 assert.ok(!matrixLookup(query(base,change,modules)));
 const historical=lookupMcpd(query(base,change,modules));
 assert.equal(historical.decision,'TEMPLATE');
 assert.ok(historical.template&&!historical.exact&&!historical.eligible&&!historical.rollback);
 const tx=await run(base,change);
 blocked(tx);
 const review=await recordedMerge(base,change,modules,version,tx);
 assert.equal(review.comparison.reason,'TEMPLATE_ONLY');
 assert.ok(!review.match&&review.blocked&&!review.eligible);
 noBindingDetails(review);
});

test('paired LDAP receipts separate temporary templates from literal rejected declarations',async()=>{
 assert.equal(fixtures.length,34);
 assert.equal(new Set(fixtures.map(r=>hash(r.change))).size,17);
 assert.equal(templates.length,4);
 for(const {part,index,base,change,modules,ref} of templates){
  const direct=part===0&&index===2;
  assert.ok(direct||part===5&&index===88);
  assert.equal(change.split(slot).length,2);
  assert.equal(ref.native,direct?'ACCEPTED':'MCPD_REJECTED');
  assert.deepEqual(ref.codes,direct?[]:['01071381']);
  assert.equal(ref.decision,'TEMPLATE');
  assert.ok(!ref.exact&&!ref.eligible&&!ref.rollback);
  const tx=await run(base,change);
  blocked(tx);
  assert.equal(tx.status,direct?'REVIEW':'FAIL');
  assert.equal(tx.generated_rollback.status,'NOT_RUN');
  const candidate=await prediction({base,change,target:version});
  const advisory=bindForward(tx,candidate);
  if(direct){
   held(advisory);
   assert.equal(advisory.prediction,'ACCEPTANCE_POSSIBLE');
   assert.equal(advisory.code,'LDAP_TEMPLATE');
  }else assertPoolFailure(tx,candidate,advisory);
  const review=await recordedMerge(base,change,modules,version,tx);
  assert.ok(review.blocked&&!review.eligible&&!review.match&&!review.record);
  assert.match(review.message,/temporary credentials/);
  held(review.comparison);
  assert.equal(review.comparison.source,'TEMPLATE');
  assert.equal(review.comparison.reason,'TEMPLATE_ONLY');
  assert.equal(review.comparison.decision,'UNKNOWN');
  assert.equal(review.comparison.match,false);
  noBindingDetails(candidate,advisory,review);
 }
});

test('deleting a placeholder object restores only modeled structure and cannot produce an eligible inverse',async()=>{
 for(const {part,base,change,modules} of templates){
  const tx=await run(base,change);
  const input={base,change,modules,version,build,tx};
  let called=false;
  const inspect=()=>{called=true;throw Error('Unexpected rehearsal')};
  const result=await acceptedReview(input,inspect);
  if(part===0){
   held(result);
   assert.equal(result.kind,'CREDENTIAL_REQUIRED');
   assert.ok(!result.structuralMatch&&!result.alternative);
   noBindingDetails(result);
  }else assert.ok(result===null);
  assert.ok(await structuralCandidate(input)===null);
  assert.ok(await rehearseStructure(input,inspect)===null);
  assert.equal(called,false);
  assert.equal(tx.changes.length,1);
  assert.equal(tx.changes[0].action,'create');
  const object=tx.changes[0].object;
  assert.ok(/^apm aaa ldap \/Common\/[\w-]+$/.test(object));
  for(const wrong of [false,true]){
   const undo='delete '+object+(wrong?'_absent':'');
   const replay=await run(base,change,undo);
   blocked(replay);
   assert.equal(replay.status,wrong||part===5?'FAIL':'REVIEW');
   if(part===5){
    assert.ok(replay.findings.some(f=>f.code==='LDAP_POOL_SELECTION'));
    assert.deepEqual(replay.manual_rollback,{status:'NOT_RUN'});
   }else{
    assert.equal(replay.manual_rollback.matches_baseline,!wrong);
    assert.ok(replay.findings.some(f=>f.code===(wrong?'ROLLBACK_INCOMPLETE':'UNDO_STRUCTURE_ONLY')));
   }
   assert.ok(!await boundMergeRecovery(replay,base,change));
  }
 }
});

test('changed placeholder, object, baseline and stale worker output cannot inherit any template outcome',async()=>{
 for(const {part,modules,base,change} of templates){
  const original=await run(base,change);
  const candidate=await prediction({base,change,target:version});
  for(const [newBase,newChange] of [
   [base,change.replace(slot,'[REDACTED]')],
   [base,change.replace('/Common/','/Common/renamed_')],
   [base.replace('lab.example.invalid','alternate.example.invalid'),change]
  ]){
   assert.ok(!matrixLookup(query(newBase,newChange,modules)));
   const stale=await recordedMerge(newBase,newChange,modules,version,original);
   assert.equal(stale.comparison.reason,'INVALID_INPUT');
   assert.ok(stale.blocked&&!stale.match&&!stale.record);
   const tx=await run(newBase,newChange);
   blocked(tx);
   assert.ok(bindForward(tx,candidate)===null);
   const pred=await prediction({base:newBase,change:newChange,target:version});
   const advisory=bindForward(tx,pred);
   if(part===5)assertPoolFailure(tx,pred,advisory);
   else held(advisory);
   if(part===0&&newChange.includes('[REDACTED]'))assert.equal(advisory.prediction,'UNKNOWN');
   const review=await recordedMerge(newBase,newChange,modules,version,tx);
   assert.equal(review.comparison.reason,'NO_MATCH');
   assert.ok(review.blocked&&!review.match&&!review.record);
   assert.ok(!await compareNames(newBase,newChange,modules,tx));
   const input={base:newBase,change:newChange,modules,version,build,tx};
   assert.ok(await acceptedReview(input,()=>{throw Error()})===null);
   assert.ok(await structuralCandidate(input)===null);
   noBindingDetails(stale,pred,review);
  }
 }
});

test('literal missing bind fields retain paired rejections and the generator never calls a URL filter an LDAP repair',async()=>{
 const controls=fixtures.filter(r=>!r.template);
 assert.equal(controls.length,30);
 let paired=0;
 for(const {part,index,modules,base,change,ref} of controls){
  const noPassword=part===5&&index===86;
  assert.ok(ref.exact&&!ref.rollback&&!ref.eligible);
  assert.equal(ref.native,'MCPD_REJECTED');
  assert.deepEqual(ref.codes,[noPassword?'01071176':'01071175']);
  const tx=await run(base,change);
  blocked(tx);
  assert.ok(tx.findings.some(f=>f.code===(noPassword?'LDAP_ADMIN_PASSWORD':'LDAP_ADMIN_DN')));
  const review=await recordedMerge(base,change,modules,version,tx);
  assert.ok(review.match&&review.blocked&&!review.eligible);
  assert.equal(review.comparison.reason,'RECORDED_REJECTION');
  noBindingDetails(review);
  if(part!=='controls')continue;
  const [first,second]=pairs[index][0].split('+');
  const draft=buildPair({first,second,profile:modules,variant:'controls'});
  assert.equal(hash(draft.proposal),hash(change));
  assert.equal(draft.correction.kind,'example');
  assert.match(draft.correction.guidance,/omits LDAP/);
  assert.ok(!draft.correction.proposal.includes('apm aaa ldap '));
  assert.ok(!draft.deploymentEnabled&&!draft.nativeVerified);
  paired++;
 }
 assert.equal(paired,26);
});
