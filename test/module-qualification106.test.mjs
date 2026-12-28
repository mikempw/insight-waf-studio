// In-memory observations exercise the matcher only. No QA driver is run
// and no transcript is written or substituted for release evidence.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {additionalSamples,extendedSamples} from '../public/extended-operations.mjs';
import {extendedRow} from '../lib/scoped-model106.mjs';
import {matchesModuleTranscript as matches,requireModuleQualification} from '../lib/module-qualification106.mjs';
import {vectors} from './module106-survey.mjs';
import {qaScope} from './qa106.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const evidence=name=>new URL('../evidence/'+name+'.json',import.meta.url);
const command=id=>vectors().find(([key])=>key===id)[1].at(-1);
const groups={
 global:['datacenter','gtm-pool','wide-ip'].map(command),
 firewall:['address-list','rule-list','policy'].map(command),
 reports:['analytics','logging'].map(command)
};
const rows=Object.values(groups).flat().map(extendedRow);
const direct=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];
const covered=['REVIEWED','DISPATCHING','RETAINED','COVERED','RETAINED','RESTORING','RESTORED'];
function synthetic(){
 const source='19f9b0a659880b8d41f6b035b190e9f7bc6f45b2';
 const supervisors=[{source,trial:hash('synthetic first'),count:7},
  {source:'b'.repeat(40),trial:hash('synthetic second'),count:11}];
 const trials=[];
 for(const slot of [1,2])for(const platform of ['linux','win32','docker'])for(const wave of ['firewall','global','reports']){
  const list=groups[wave];
  const started=1000*trials.length+1;
  const batches=list.map((cmd,index)=>({group:wave,index,digest:hash(cmd),samples:Array(4).fill('A'.repeat(16)),
   history:[...(index<list.length-1&&wave!=='reports'?covered:direct)],replayRejected:true}));
  trials.push({slot,disposableCopy:true,grant:hash('synthetic grant '+started),trial:supervisors[trials.length<7?0:1].trial,
   started,finished:started+500,managementRestored:true,baselineMatched:true,
   result:{result:'OBSERVED',status:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:'afm,asm,avr,gtm,ltm',
    platform,wave,batches,cleanup:true,productionApproved:false}});
 }
 return {version:'1.06',source,stage:8,supervisors,trials};
}

test('The eight typed shapes independently match the three ordered QA scopes on both slots',()=>{
 const record=synthetic();
 assert.equal(rows.length,8);
 assert.equal(record.trials.length,18);
 assert.equal(record.trials.flatMap(t=>t.result.batches).length,48);
 for(const {result:{platform,wave}} of record.trials)
  assert.equal(qaScope(platform,wave),hash(JSON.stringify([platform,wave,[groups[wave]]])));
 for(const row of rows){
  assert.equal(matches(record,[row]),true);
  assert.equal(matches(record,[{command:row.command,module:row.module,task:row.task}]),false);
  for(const patch of [{module:'other'},{task:'other'},{family:'other'},{object:'other'},{value:'other'},
   {kind:'other'},{key:'other'},{extension:false},{create:false},{extra:true},{command:' '+row.command},
   {command:row.command+'\n'+row.command},{command:row.command+'; list'}])
   assert.equal(matches(record,[{...row,...patch}]),false,String(row.task));
 }
 for(const text of [groups.global[1].replace('.81','.92'),groups.firewall[0].replace('qa_addr','app_addr'),
  groups.reports[1].replace('qa_log','audit_log')])assert.equal(matches(record,[extendedRow(text)]),true);
 for(const input of [null,[],[null],[{}],new Array(1),rows,[rows[0],rows[0]],
  ...[...extendedSamples,...additionalSamples].map(cmd=>[extendedRow(cmd)])])
  assert.equal(matches(record,input),false);
});

test('The supervisor transition is fixed to the original seven slot 1 combinations and eleven later runs',()=>{
 for(const mutate of [
  t=>delete t.supervisors,t=>t.supervisors.pop(),t=>t.supervisors.push(t.supervisors[0]),
  t=>t.supervisors.reverse(),t=>t.supervisors[0].extra=true,t=>t.supervisors[1].extra=true,
  t=>t.supervisors[0].source='c'.repeat(40),t=>t.source=t.supervisors[0].source='c'.repeat(40),
  t=>t.supervisors[1].source=t.source,t=>t.supervisors[1].source=null,
  t=>t.supervisors[1].source='Z'.repeat(40),t=>t.supervisors[0].trial=1,
  t=>t.supervisors[1].trial=t.supervisors[0].trial,t=>t.supervisors[1].trial='bad',
  t=>t.supervisors[0].count='7',t=>t.supervisors[1].count=10,
  t=>{t.supervisors[0].count=8;t.supervisors[1].count=10;t.trials[7].trial=t.supervisors[0].trial},
  t=>t.trials[6].trial=t.supervisors[1].trial,t=>t.trials[7].trial=t.supervisors[0].trial,
  t=>t.trials[0].grant=t.supervisors[1].trial,t=>t.trials[7].grant=t.trials[6].grant,
  t=>t.trials[7].started=t.trials[6].finished
 ]){
  const record=synthetic();
  mutate(record);
  assert.equal(matches(record,[rows[0]]),false,String(mutate));
 }
 // Preserve all 18 distinct triples, specimen hashes, times and valid
 // supervisor counts while swapping only the lab work across the boundary.
 for(let i=0;i<7;i++)for(let j=7;j<18;j++){
  const record=synthetic(),a=record.trials[i],b=record.trials[j];
  [a.slot,b.slot]=[b.slot,a.slot];
  [a.result,b.result]=[b.result,a.result];
  assert.equal(matches(record,[rows[0]]),false);
 }
});

test('Stage 8 requires exactly one serialized, restored run per slot, platform and wave',()=>{
 for(const mutate of [
  t=>t.version='1.0',t=>t.stage=7,t=>t.source='missing',t=>t.validationOnly=true,
  t=>t.trials.pop(),t=>t.trials.push(t.trials[0]),t=>t.trials.reverse(),
  t=>t.trials[0].slot=2,t=>t.trials[9].slot='1',t=>t.trials[9].slot=3,t=>t.trials[0].disposableCopy=false,
  t=>t.trials[0].result=t.trials[3].result,t=>t.trials[1].result=t.trials[0].result,
  t=>t.trials[9].grant=t.trials[0].grant,t=>t.trials[10].grant=t.trials[0].trial,
  t=>t.trials[13].trial=hash('another build'),t=>t.trials[0].grant='missing',
  t=>t.trials.forEach(run=>run.trial=null),t=>t.trials[0].started=0,t=>t.trials[6].started=t.trials[5].finished,
  t=>t.trials[0].finished=t.trials[0].started,t=>t.trials[5].started+=0.25,
  t=>t.trials[17].finished=Number.MAX_SAFE_INTEGER+1,t=>t.trials[17].managementRestored=false,
  t=>t.trials[2].baselineMatched=false,t=>t.trials[1].extra=true
 ]){
  const record=synthetic();
  mutate(record);
  assert.equal(matches(record,[rows[0]]),false,String(mutate));
 }
 for(const patch of [{version:'17.5.1.5'},{build:'0.0.26'},{modules:'asm,ltm'},{modules:'afm,avr,asm,gtm,ltm'},
  {platform:'other'},{wave:'settings'},{status:'FAILED'},{result:'DISCARDED'},{cleanup:false},
  {productionApproved:true},{validationOnly:true},{batches:[]}]){
  const record=synthetic();
  Object.assign(record.trials[17].result,patch);
  assert.equal(matches(record,[rows[0]]),false,JSON.stringify(patch));
 }
});

test('Every command requires exact digest, order, replay rejection, service samples and rollback disposition',()=>{
 for(let i=0;i<18;i++)for(const mutate of [
  a=>a.pop(),a=>a.push(a[0]),a=>a.reverse(),a=>a[0]=a[1],(a,b)=>b.index=99,
  (a,b)=>b.group='other',(a,b)=>b.digest=hash('other command'),(a,b)=>b.replayRejected=false,
  (a,b)=>b.history.reverse(),(a,b)=>b.history.pop(),(a,b)=>b.history[4]='UNCERTAIN',
  (a,b)=>b.history=[...covered],a=>a[0].history=a.length===2?[...covered]:[...direct],
  (a,b)=>b.samples.pop(),(a,b)=>b.samples[0]='A'.repeat(15),(a,b)=>b.samples[3]='B'.repeat(16),
  (a,b)=>b.extra=true
 ]){
  const record=synthetic(),batches=record.trials[i].result.batches;
  mutate(batches,batches.at(-1));
  assert.equal(matches(record,[rows[i%rows.length]]),false,String(mutate));
 }
});

test('Only pinned local stage 8 evidence can lift this hold',()=>{
 for(const name of ['extended-106-initial','extended-106-live','additional-106-live'])
  assert.equal(matches(JSON.parse(readFileSync(evidence(name),'utf8')),[rows[0]]),false);
 for(const invalid of [[],rows,synthetic(),[extendedRow(additionalSamples[0])]])
  assert.throws(()=>requireModuleQualification(invalid),/MODULE_UNQUALIFIED/);
 for(const row of rows){
  if(existsSync(evidence('module-106-live')))assert.equal(requireModuleQualification([row]),true);
  else assert.throws(()=>requireModuleQualification([row],synthetic()),/MODULE_UNQUALIFIED/);
 }
});
