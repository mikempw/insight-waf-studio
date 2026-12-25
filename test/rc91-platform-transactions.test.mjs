// The VE probes discarded all commands. The explicit settings used below
// are synthetic prior stanzas. Neither receipt establishes their presence.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {singletons} from './rc46-platform.mjs';
import {checkPriorReceipt} from './rc91-prior-trial.mjs';
import {settingsRows} from '../public/rc88-settings-draft.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {boundRecovery} from '../public/rollback-evidence.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';

const profiles=['asm,ltm','apm,ltm'];
const kinds=['ntp','analytics','schedule'];
const sha=s=>createHash('sha256').update(s).digest('hex');
const native=process.platform==='linux'&&process.arch==='x64';
const settings=kinds.map(kind=>{
 const {name,change,prior}=settingsRows.find(r=>r.modules==='asm,ltm'&&r.kind===kind);
 const [,effective,forward,inverse]=singletons.get(change.trim());
 assert.equal(prior,name+' { '+effective+' }\n');
 return {kind,name,change,prior,forward,inverse};
});

function receipt(file,digest){
 const raw=readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),digest);
 const record=checkPriorReceipt(JSON.parse(raw));
 assert.equal(record.suite,sha(JSON.stringify([...singletons])));
 assert.deepEqual([record.version,record.build,record.status,record.validationOnly,record.unchanged],
  ['17.5.1.6','0.0.25','HOLD',true,true]);
 for(const key of ['rollbackVerified','serviceRecoveryVerified','historicalRecoveryVerified',
  'exclusiveWriterProven','reentryAuthorized','deploymentEnabled'])assert.equal(record[key],false);
 assert.deepEqual(record.reports.map(r=>r.modules),profiles);
 for(const r of record.reports){
  assert.deepEqual(r.accepted,kinds.flatMap(k=>['forward','inverse','combined'].map(step=>k+'/'+step)));
  for(const {kind} of settings)assert.equal(r.effective[kind],'MATCH');
 }
 return record;
}
const original=receipt('rc91-ve-prior.json','499793d16387d93e3210bd19b8e0b1dae347e3f379b08b19069b26b83bf326fa');

test('two paired discard receipts bind the identical fixed commands and preserve both recovery holds',()=>{
 const repeat=receipt('rc91-ve-prior-transactions.json','716db3d723bdc46dc9e2289fb53858e3bcd0e17b2a7bdd70417d7aecfb918ef6');
 assert.ok(original.finished<repeat.started);
 assert.notEqual(repeat.evidence,original.evidence);
 assert.equal(repeat.suite,original.suite);
 assert.deepEqual(repeat.reports,original.reports);
 for(const r of repeat.reports){
  assert.deepEqual(kinds.map(k=>r.stanzas[k]),['EMPTY','ABSENT','ABSENT']);
 }
});

function restored(tx,name,undo,source){
 const {change_report:r}=tx;
 const step={action:'modify',line:1,object:name,status:'STAGED',step:1};
 assert.deepEqual([tx.status,tx.forward_status,tx.mode,tx.target_version,tx.applied,tx.native_verified],
  ['PASS','PASS','transaction',original.version,false,false]);
 assert.deepEqual(tx.steps,[step]);
 assert.deepEqual(tx.changes.map(c=>[c.action,c.object]),[['update',name]]);
 assert.equal(tx.coverage.gap_count,0);
 assert.deepEqual(tx.findings,[]);
 assert.deepEqual(tx.rollback,{matches_baseline:true,residual_objects:[],status:'PASS',
  steps:[{action:'restore',object:name,undo_step:1}]});
 // The generated script ends in LF. The supplied literal command does not.
 const script=undo+'\n';
 assert.deepEqual(tx.generated_rollback,{command_count:1,matches_baseline:true,native_verified:false,
  script,status:'PASS'});
 assert.deepEqual(tx.rollback_gate,{required:true,source,status:'VERIFIED',verified:true});
 assert.deepEqual(r.rollback.gate,tx.rollback_gate);
 assert.equal(r.sha256.rollback,sha(source==='supplied'?undo:script));
 assert.equal(r.decision,'BLOCK');
 assert.deepEqual(r.factors.filter(f=>f.points>=80).map(f=>[f.code,f.points]),[['PLATFORM_RECOVERY',80]]);
 if(source==='supplied'){
  assert.equal(tx.manual_rollback.status,'PASS');
  assert.equal(tx.manual_rollback.matches_baseline,true);
  assert.deepEqual(tx.manual_rollback.residual_objects,[]);
  assert.equal(tx.manual_rollback.coverage.gap_count,0);
  assert.deepEqual(tx.manual_rollback.steps,[step]);
 }else assert.equal(tx.manual_rollback.status,'NOT_REQUESTED');
}

function blocked(tx){
 assert.equal(tx.status,'FAIL');
 assert.equal(tx.change_report.decision,'BLOCK');
 assert.equal(tx.rollback_gate.verified,false);
 assert.equal(tx.change_report.rollback.gate.verified,false);
 assert.notEqual(tx.manual_rollback.matches_baseline,true);
 assert.notEqual(tx.generated_rollback.matches_baseline,true);
 assert.equal(tx.generated_rollback.script,undefined);
 assert.equal(tx.applied,false);
 assert.equal(tx.native_verified,false);
}

// editInspector compares each complete worker report against the Linux CLI
// (including the process exit code) and checks the hashes of each input.
for(const modules of profiles){
 test(modules+' · six platform TMSH directions require exact prior settings and retain the operational block',async()=>{
  const {inspect}=editInspector(native);
  const inventory=modeledBaseline(modules);
  const seen=new Set();
  for(const {name,prior,change,forward,inverse} of settings){
   for(const [before,command,undo] of [[prior,forward,inverse],[change,inverse,forward]]){
    const base=inventory+before;
    seen.add(command);
    const generated=await inspect(base,command);
    restored(generated,name,undo,'generated');
    assert.equal(await boundRecovery(generated,base,command),true);
    assert.equal(await boundRecovery(generated,inventory,command),false);
    assert.equal(await boundRecovery(generated,base,undo),false);
    const supplied=await inspect(base,command,undo);
    restored(supplied,name,undo,'supplied');
    assert.deepEqual(supplied.change_report.factors,generated.change_report.factors);
    const wrong=await inspect(base,command,command);
    blocked(wrong);
    assert.equal(wrong.forward_status,'PASS');
    assert.equal(wrong.manual_rollback.status,'FAIL');
    assert.equal(wrong.manual_rollback.matches_baseline,false);
    assert.deepEqual(wrong.manual_rollback.residual_objects,[name]);
    assert.ok(wrong.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
    for(const code of ['PLATFORM_RECOVERY','ROLLBACK_BLOCKED'])
     assert.ok(wrong.change_report.factors.some(f=>f.code===code&&f.points===80));
    for(const missing of [inventory,inventory+name+' { }\n']){
     for(const offered of [undefined,undo]){
      const held=await inspect(missing,command,offered);
      blocked(held);
      assert.equal(held.forward_status,'FAIL');
      assert.equal(held.manual_rollback.status,offered?'NOT_RUN':'NOT_REQUESTED');
      assert.ok(held.findings.some(f=>f.code==='TRANSACTION'));
     }
    }
   }
  }
  assert.equal(seen.size,6);
 });
}
