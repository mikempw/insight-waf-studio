// Six reviews have no verified inverse. Probe the exact worker with alternate
// starting states. Neither a redacted template nor an empty stanza proves the
// original effective state. No credentials, directory calls or VE writes.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {rehearseLdap} from '../public/rc88-review.mjs';
import snapshot from '../public/qualification-data.mjs';
import {reviewBindings} from './rc88-review-bindings.mjs';
import {replayBase} from './rc30-coverage.mjs';
import originals from './rc87-inputs.json' with {type:'json'};

const hash=text=>createHash('sha256').update(text).digest('hex');
const report=await reviewBindings();
const held=report.rows.filter(c=>!c.syntheticControl);
assert.equal(held.length,6);
const bytes=readFileSync(new URL('./recorded-rc88/offline-worker.js',import.meta.url));
assert.equal(hash(bytes),report.worker);
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(bytes.toString(),worker);

async function inspect(c,prior,change,undo,action){
 const base=replayBase([report.version,report.build,c.profile,c.original].join('/'))+prior;
 assert.equal(hash(change),c.original);
 worker.result=null;
 await worker.onmessage({data:{base,change,mode:undo?9:1,network:'',strict:true,
  target:report.version+(undo?'\n'+undo:'')}});
 const r=worker.result;
 assert.deepEqual([r.strict,r.mode,r.target_version,r.native_verified],[true,'merge',report.version,false]);
 const digests=r.change_report.sha256;
 assert.equal(digests.baseline,hash(base));
 assert.equal(digests.proposal,c.original);
 if(undo)assert.equal(digests.rollback,hash(undo));
 assert.deepEqual(Array.from(r.changes,x=>x.action),[action]);
 assert.notEqual(r.status,'PASS');
 assert.equal(r.generated_rollback.script,undefined);
 assert.equal(await boundMergeRecovery(r,base,change),false);
 const noChange=!undo&&action==='unchanged';
 assert.equal(r.rollback_gate.status,noChange?'NO_CHANGE':'BLOCKED');
 assert.equal(r.change_report.decision,noChange?'REVIEW':'BLOCK');
 assert.ok(r.findings.some(f=>f.code==='OPAQUE'));
 assert.doesNotMatch(JSON.stringify(r),/@EPHEMERAL@|@PREVIOUS@|cn=reader|dc=example/i);
 return r;
}

test('LDAP deletion can restore absence only structurally and cannot restore an existing binding',async()=>{
 const cases=held.filter(c=>c.scope==='SYNTHETIC_BINDS_ONLY');
 assert.deepEqual(cases.map(c=>c.profile).sort(),['apm,asm,ltm','apm,ltm','asm,ltm']);
 const undo='delete apm aaa ldap /Common/qa_ldap\n';
 for(const c of cases){
  const [template]=originals.filter(x=>x.sha256===c.original);
  const change=template.text;
  assert.match(change,/@EPHEMERAL@/);
  const prior=change.replace('@EPHEMERAL@','@PREVIOUS@');
  const row=snapshot.rows.find(r=>r.modules===c.profile&&r.validation87?.template);
  assert.ok(template.sources.some(s=>s.modules===c.profile&&s.source+' #'+s.index===row.validation87.original));
  for(const [before,action] of [['','create'],[change,'unchanged'],[prior,'update'],
   [change.replace('192.0.2.22','192.0.2.23'),'update']]){
   await inspect(c,before,change,undefined,action);
   const r=await inspect(c,before,change,undo,action);
   assert.equal(r.rollback_gate.verified,false);
   assert.ok(r.findings.some(f=>f.code==='UNDO_STRUCTURE_ONLY'));
   assert.equal(r.manual_rollback.matches_baseline,!before);
   if(before){
    assert.equal(r.status,'FAIL');
    assert.ok(r.manual_rollback.residual_objects.includes('apm aaa ldap /Common/qa_ldap'));
   }else{
    assert.equal(r.status,'REVIEW');
    assert.equal(r.manual_rollback.residual_objects.length,0);
   }
   const wrong=await inspect(c,before,change,undo.replace('qa_ldap','qa_other'),action);
   assert.equal(wrong.manual_rollback.matches_baseline,false);
   assert.equal(wrong.status,'FAIL');
  }
  // Independent replay of directory evidence remains necessary even when
  // removal matched structurally. A successful revocation API response alone
  // is insufficient if a new bind can still use the temporary identity.
  for(const state of ['absent','existing']){
   const result=rehearseLdap(row,state,'stillValid');
   assert.equal(result.outcome,'MISMATCH');
   assert.equal(result.checks.find(x=>x.step==='Disposable account').matched,true);
   assert.equal(result.checks.find(x=>x.step==='Fresh bind after revocation').matched,false);
   assert.equal(result.rollbackVerified,false);
  }
 }
});

test('SSLO first use, residual stanza, explicit levels and confirmed no-op require distinct decisions',async()=>{
 const cases=held.filter(c=>c.scope!=='SYNTHETIC_BINDS_ONLY');
 assert.equal(cases.length,3);
 const change='sys provision sslo { level nominal }\n';
 const residual='sys provision sslo { }\n';
 for(const c of cases){
  const row=snapshot.rows.find(r=>r.modules===c.profile&&r.platformExample?.sha256===c.original);
  const unchanged=c.scope==='OMIT_IF_NOMINAL';
  assert.equal(row.platformExercise.outcome,unchanged?'unchanged':'residue');
  assert.equal(row.modules.split(',').includes('sslo'),unchanged);
  const seen=new Set();
  // Each state is synthetic. Nominal on the first-use profile is a changed
  // precondition, never retroactive evidence that first use was unnecessary.
  for(const [prior,action] of [['','create'],[residual,'update'],[change.replace('nominal','none'),'update'],
   [change.replace('nominal','minimum'),'update'],[change,'unchanged']]){
   const r=await inspect(c,prior,change,undefined,action);
   seen.add(r.change_report.sha256.baseline);
   assert.equal(r.findings.some(f=>f.code==='FIRST_USE_RESIDUE'),!prior);
   assert.equal(r.rollback_gate.status==='NO_CHANGE',prior===change);
   for(const undo of ['modify sys provision sslo level none\n','delete sys provision sslo\n']){
    const bad=await inspect(c,prior,change,undo,action);
    assert.equal(bad.status,'FAIL');
    assert.equal(bad.rollback_gate.verified,false);
    assert.equal(bad.manual_rollback.matches_baseline,false);
   }
  }
  assert.equal(seen.size,5);
 }
});
