import test from 'node:test';
import assert from 'node:assert/strict';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
import {boundRecovery} from '../public/rollback-evidence.mjs';
import {faststackEvidence} from '../public/rc91-faststack-builder.mjs';
import {profileFix} from '../public/rc91-profile-fix.mjs';
import {fpcustomVectors} from './rc91-fpcustom-vectors.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';
import {hash,inspect,read} from './rc91-transaction-replay.mjs';

const cases=fpcustomVectors();
const plan=read('test/rc91-fpcustom-plan.json');
const frozen=JSON.parse(plan);
const raw=read('test/rc91-ve-fpcustom.json');
const receipt=checkFaststackReceipt('fpcustom',JSON.parse(raw));

test('separate host, monitor and nonstandard port holdouts match both VE observations',async()=>{
 assert.equal(hash(plan),'c3bbe7bb4b94c540695aa281091d811c4b8878f68369206b4ebdc5e847a6fe57');
 assert.equal(hash(raw),'0db60876577c6cd4b3346c655766383ffeccf26112141c117f661910c55192ce');
 assert.equal(frozen.worker,'c4beae5ebf621d6d11c30fbf3fa61e76d4e1e834d62f2a2b16cde405bf571dfa');
 assert.equal(frozen.baseline,hash(labBase));
 assert.deepEqual(receipt.profiles,['asm,ltm','apm,ltm']);
 assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.rollbackVerified&&!receipt.deploymentEnabled);
 assert.deepEqual(receipt.reports[0],receipt.reports[1]);
 assert.equal(cases.length,24);
 let accepted=0,refused=0,omissions=0;
 for(const [i,{id,commands}] of cases.entries()){
  const [name,status,code]=receipt.reports[0][i];
  const text=commands.join('\n'),before=frozen.rows[i];
  const tx=await inspect(labBase,text);
  assert.deepEqual([name,before.id,before.proposal],[id,id,hash(text)]);
  const yes=status==='ACCEPTED';
  const outcome=yes?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK';
  assert.equal(before.prediction,outcome,id);
  assert.equal(await tmshForecast(tx,labBase,text,inspect),outcome,id);
  // This holdout does not belong to the editor's exact example catalog.
  assert.equal(await faststackEvidence(labBase,text),null);
  const fix=await profileFix(tx,labBase,text,inspect);
  if(!yes){
   assert.deepEqual([status,code],['MCPD_REJECTED','01070734:3']);
   assert.equal(tx.status,'FAIL');
   assert.equal(tx.rollback_gate.verified,false);
   assert.ok(tx.findings.some(f=>f.f5_reference?.message_id==='01070734'));
   assert.equal(i%2,0);
   assert.equal(fix.text,cases[i+1].commands.join('\n'));
   for(const report of receipt.reports)
    assert.deepEqual(report[i+1],[cases[i+1].id,'ACCEPTED',null]);
   refused++;
   continue;
  }
  assert.equal(code,null);
  assert.equal(fix,null);
  assert.equal(tx.status,'PASS');
  assert.ok(await boundRecovery(tx,labBase,text));
  const undo=tx.generated_rollback.script.trimEnd().split('\n');
  assert.equal(undo.length,3);
  const restored=await inspect(labBase,text,undo.join('\n')+'\n');
  assert.ok(restored.manual_rollback.matches_baseline&&restored.rollback_gate.verified);
  for(const j of undo.keys()){
   const short=await inspect(labBase,text,undo.toSpliced(j,1).join('\n')+'\n');
   assert.equal(short.manual_rollback.matches_baseline,false);
   assert.equal(short.rollback_gate.verified,false);
   omissions++;
  }
  accepted++;
 }
 assert.deepEqual({accepted,refused,omissions},{accepted:16,refused:8,omissions:48});
});
