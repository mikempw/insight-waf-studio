import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {compileProposal,qualifyTransaction,inverseLines} from '../lib/verified-plan.mjs';
import {readback,planRequest} from '../lib/plan-mcp.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {pairedUndo} from '../lib/paired107.mjs';
import {builder} from './temporal-attended.mjs';
import {combinedGroups} from './combined107-exercise.mjs';
const make=await builder();
const digest='a'.repeat(64);
const original='17.5.1.6 0.0.25 nominal Standalone '+Array(3).fill(digest).join(' ');
for(const [wave,[change]] of Object.entries(combinedGroups).filter(([wave])=>wave.startsWith('ui-'))){
 test(wave+' has one controller shape, reverse order, no wider authorization',async()=>{
  const rows=compileProposal(change),inverse=pairedUndo(rows),undo=inverse.join('\n');
  assert.equal(requireExtendedQualification(rows),true);
  assert.deepEqual(inverseLines(rows,undo),inverse);
  assert.throws(()=>requireExtendedQualification([{...rows[0],object:'/Common/other'}]));
  for(const variant of [change+'\n'+change,change+'\n',change.replace('/Common/','/Other/'),change.replace('/Common/','/Common/other_')])
   assert.throws(()=>planRequest('review',{change:variant}));
  assert.throws(()=>inverseLines(rows,undo+'\n'));
  if(wave==='ui-linked'){
   for(const command of [...change.split('\n'),change.split('\n').reverse().join('\n')])
    assert.throws(()=>compileProposal(command));
   assert.throws(()=>inverseLines(rows,inverse.toReversed().join('\n')));
  }
  const plan={format:2,change,original,untouched:digest,undo};
  if(rows[0].id){
   const raw='STUDIO107 '+rows[0].id+' apm,asm,ltm ABSENT COMPLETE\n';
   const held=raw.replace('ABSENT','PRESENT');
   assert.equal((await qualifyTransaction(raw,change,original)).undo,undo);
   for(const invalid of [held,raw+raw,raw.replace('apm,',''),raw.trim(),raw.replace('COMPLETE','')])
    await assert.rejects(qualifyTransaction(invalid,change,original));
   assert.throws(()=>readback(rows,raw,undo));
   readback(rows,held,undo);
  }
  for(const action of ['inspect','review','deploy','rollback']){
   const script=make(action,plan,rows);
   assert.ok(script.includes('guard_submission')&&script.includes('POST_INVERSE'));
   assert.ok(!script.includes("list recursive' 2>/dev/null | stable_virtual_time | digest"));
   if(process.platform!=='win32'){
    const run=spawnSync('/bin/bash',['-n'],{input:script,encoding:'utf8'});
    assert.equal(run.status,0,run.stderr);
   }
  }
 });
}
