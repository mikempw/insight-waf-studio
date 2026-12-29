// In-memory examples only. No target, journal, credential or worker access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {combinedGroups,combinedBatches} from './combined107-exercise.mjs';
import {extendedRow} from '../lib/scoped-model106.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';
import {matchesProtectionTranscript as matches,requireProtectionQualification} from '../lib/protection-qualification107.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const commands=combinedGroups.protection;
const rows=commands.map(extendedRow);
function synthetic(){
 const trial=hash('synthetic trial');
 const trials=[];
 for(const slot of [1,2])for(const platform of ['linux','win32','docker']){
  const started=1000*trials.length+1;
  const batches=commands.map((command,index)=>({
   group:'protection',index,digest:hash(command),samples:Array(4).fill('A'.repeat(16)),
   history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],replayRejected:true
  }));
  trials.push({slot,disposableCopy:true,grant:hash('synthetic grant '+started),trial,started,finished:started+500,
   managementRestored:true,baselineMatched:true,
   result:{version:'17.5.1.6',build:'0.0.25',modules:'apm,asm,ltm',platform,wave:'protection',batches,
    status:'OBSERVED',result:'OBSERVED',cleanup:true,productionApproved:false}});
 }
 return {version:'1.07',source:'9822dc0f28212228a311a49ba09a3f90fd2a4e5c',
  supervisor:'9822dc0f28212228a311a49ba09a3f90fd2a4e5c',trial,trials};
}

test('the six paired protection trials bind the exact detached commands, never a broader SWG or bot profile',()=>{
 const record=synthetic(),snapshot=structuredClone(record);
 assert.equal(record.trials.length,6);
 assert.equal(record.trials.flatMap(r=>r.result.batches).length,12);
 for(const {result} of record.trials)assert.equal(combinedBatches(result.wave,result.batches),true);
 for(const row of rows){
  assert.equal(matches(record,[row]),true);
  for(const patch of [{command:row.command+' '},{command:row.command+'\n'+row.command},{module:'other'},
   {task:'other'},{family:'carrier'},{object:'/Common/another'},{key:'other'},{kind:'other'},{value:'other'},
   {create:false},{extension:false},{extra:true}])assert.equal(matches(record,[{...row,...patch}]),false);
  const renamed={...row,object:'/Common/new_name',key:row.kind+' /Common/new_name',
   command:row.command.replace(row.object,'/Common/new_name')};
  assert.equal(matches(record,[renamed]),false);
 }
 assert.deepEqual(record,snapshot);
 const filter=extendedOperation('swg','URL filter');
 assert.ok(filter.requires.includes('swg'));
 for(const invalid of [null,[],[null],[{}],new Array(1),rows,rows[0],[filter],[{command:commands[0]}],
  [{...rows[1],command:commands[1].replace('disabled','enabled')}],
  [{...rows[1],command:'create security bot-defense profile /Common/qa_bot defaults-from /Common/bot-defense-balanced'}]])
  assert.equal(matches(record,invalid),false);
});

test('both slots require distinct nonoverlapping grants under the exact source, supervisor and common trial',()=>{
 for(const mutate of [
  r=>r.version='1.06',r=>r.source='f'.repeat(40),r=>r.supervisor='0'.repeat(40),r=>r.stage=8,
  r=>r.trial='not-a-digest',r=>r.trial=hash('other'),r=>r.trials[1].trial=hash('other'),
  r=>r.trials.pop(),r=>r.trials.reverse(),r=>r.trials.push(r.trials[0]),r=>delete r.trials[4],
  r=>r.trials[0].grant=r.trial,r=>r.trials[1].grant=r.trials[0].grant,r=>r.trials[0].grant='A'.repeat(64),
  r=>r.trials[1].started=r.trials[0].finished,r=>r.trials[0].finished=r.trials[0].started,
  r=>r.trials[0].started=0,r=>r.trials[0].finished=1.5,r=>r.trials.at(-1).finished=Number.MAX_SAFE_INTEGER+1,
  r=>r.trials[0].slot=2,r=>r.trials[2].slot='1',r=>r.trials[5].slot=3,
  r=>r.trials[1].result.platform='linux',r=>r.trials[5].result.platform='darwin'
 ]){
  const record=synthetic();
  mutate(record);
  assert.equal(matches(record,[rows[0]]),false,String(mutate));
 }
 for(const record of [null,{},[],{trials:null}])assert.equal(matches(record,[rows[0]]),false);
});

test('every trial requires the right profile and a restored copy, correct order, replay denial and four healthy batches per command',()=>{
 for(const index of [0,5])for(const mutate of [
  t=>t.disposableCopy=false,t=>t.managementRestored=false,t=>t.baselineMatched=false,t=>t.other=true,
  t=>t.result.status='HOLD',t=>t.result.result='DISCARDED',t=>t.result.cleanup=false,
  t=>t.result.productionApproved=true,t=>t.result.deploymentEnabled=true,t=>t.result.build='0.0.24',
  t=>t.result.version='21.1',t=>t.result.modules='apm,asm,ltm,swg',t=>t.result.modules='apm,ltm',
  t=>t.result.wave='only-filter',t=>t.result.batches.pop(),t=>t.result.batches.reverse(),
  t=>t.result.batches[0].index=1,t=>t.result.batches[1].group='only-bot-strict',
  t=>t.result.batches[1].digest=hash('other'),t=>t.result.batches[0].replayRejected=false,
  t=>t.result.batches[0].history.splice(3,0,'COVERED','RETAINED'),t=>t.result.batches[1].history.pop(),
  t=>t.result.batches[1].samples.pop(),t=>t.result.batches[1].samples[0]='B'.repeat(16),
  t=>t.result.batches[0].samples[3]='A'.repeat(15)+'?',t=>t.result.batches[0].samples[0]='A'.repeat(15)
 ]){
  const record=synthetic();
  mutate(record.trials[index]);
  for(const row of rows)assert.equal(matches(record,[row]),false,String(mutate));
 }
});

test('paired observations apply only to the two exact detached commands',()=>{
 for(const row of rows)assert.equal(requireProtectionQualification([row]),true);
 assert.throws(()=>requireProtectionQualification(rows),/PROTECTION_UNQUALIFIED/);
 assert.throws(()=>requireProtectionQualification([{...rows[1],value:'enabled'}]),/PROTECTION_UNQUALIFIED/);
});
test('neither missing receipts nor a caller-supplied or unpinned passing transcript can lift the hold',t=>{
 const record=synthetic();
 let value;
 const stub=t.mock.method(fs,'readFileSync',()=>{
  if(value===undefined)throw Error('unavailable');
  return value;
 });
 try{
  syncBuiltinESMExports();
  for(const row of rows){
   for(value of [undefined,'{',JSON.stringify(record)]){
    assert.throws(()=>requireProtectionQualification([row]),/PROTECTION_UNQUALIFIED/);
    assert.throws(()=>requireProtectionQualification([row],record),/PROTECTION_UNQUALIFIED/);
   }
  }
 }finally{stub.mock.restore();syncBuiltinESMExports()}
});
