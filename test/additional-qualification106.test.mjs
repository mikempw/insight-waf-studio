// The only synthetic transcripts live in memory. They exercise matching
// without writing evidence or replacing a deployment authorization.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {additionalSamples,extendedSamples} from '../public/extended-operations.mjs';
import {extendedRow} from '../lib/scoped-model106.mjs';
import {matchesIdleControls,matchesAdditionalTranscript as matches,requireAdditionalQualification} from '../lib/additional-qualification106.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const evidence=name=>new URL('../evidence/'+name+'.json',import.meta.url);
const samples=[
 'modify sys dns name-servers replace-all-with { 198.18.78.4 }',
 'modify sys url-db download-schedule urldb status false',
 'create cm traffic-group /Common/qa_group description qa',
 'create cm device-group /Common/qa_group type sync-only',
 'create auth partition qa_studio'
];
const rows=samples.map(command=>extendedRow(command));
function synthetic(){
 const trials=[];
 for(const modules of ['apm,ltm','asm,ltm'])for(const platform of ['docker','linux','win32'])for(const wave of ['empty','names']){
  const started=100*trials.length+1;
  const batches=(wave==='names'?samples.slice(0,2):samples.slice(2)).map((command,index)=>({
   group:wave,index,digest:hash(command),history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],
   samples:Array(4).fill('AAAAAAAAAAAAAAAA'),replayRejected:true
  }));
  trials.push({grant:hash('synthetic grant '+started),trial:hash('synthetic controller'),started,finished:started+50,
   managementRestored:true,baselineMatched:true,result:{platform,modules,wave,batches,cleanup:true,
    result:'OBSERVED',status:'OBSERVED',version:'17.5.1.6',build:'0.0.25',productionApproved:false}});
 }
 return {stage:7,source:'9490c2efdad05c24ece4ce0848f7038529df39a0',version:'1.06',trials};
}

test('Stage 7 covers five canonical typed forms separately, including fresh parameters',()=>{
 assert.deepEqual(additionalSamples,samples);
 const transcript=synthetic();
 assert.equal(transcript.trials.flatMap(t=>t.result.batches).length,30);
 for(const row of rows){
  assert.equal(matches(transcript,[row]),true);
  for(const patch of [{module:'wrong'},{task:'wrong'},{kind:'other'},{extension:false},{create:!row.create},
   {candidateOnly:false},{object:'other'},{key:'other'},{value:'other'},{extra:true},
   {command:row.command+'\n'},{command:row.command+'; list'},{command:row.command+'\n'+row.command}])
   assert.equal(matches(transcript,[{...row,...patch}]),false);
 }
 for(const text of [samples[0].replace('.4 ','.9 '),samples[2].replace('qa_group','qa_custom'),
  samples[3].replace('qa_group','qa_custom'),samples[4].replace('qa_studio','qa_custom')])
  assert.equal(matches(transcript,[extendedRow(text)]),true);
 for(const wrong of [null,[],[null],[{}],[rows[0],rows[0]],rows,new Array(1),
  ...extendedSamples.map(command=>[extendedRow(command)])])assert.equal(matches(transcript,wrong),false);
 for(const command of [samples[1].replace('false','true'),samples[3].replace('qa_group','gtm'),
  samples[4].replace('qa_studio','Common')])assert.equal(matches(transcript,[{...rows[1],command}]),false);
});

test('Source, unique grants, serialized times, build and both complete profiles are mandatory',()=>{
 for(const mutate of [
  t=>t.source='a'.repeat(40),t=>t.version='1.0.6',t=>t.stage=6,t=>t.validationOnly=true,
  t=>t.trials.pop(),t=>t.trials.push(t.trials[1]),t=>t.trials[4].result=t.trials[0].result,
  t=>t.trials[7].grant=t.trials[0].grant,t=>t.trials[4].trial=hash('other trial'),
  t=>t.trials.forEach(r=>r.trial='unknown'),t=>t.trials[1].started=t.trials[0].finished,
  t=>t.trials[0].started=0,t=>t.trials[2].finished=t.trials[2].started,
  t=>t.trials[1].started+=0.5,t=>t.trials[11].finished=Number.MAX_SAFE_INTEGER+1,
  t=>t.trials[9].baselineMatched=false,t=>t.trials[7].managementRestored=false,
  t=>t.trials[2].unexpected=true,t=>t.trials[3].grant='invalid'
 ]){
  const transcript=synthetic();
  mutate(transcript);
  assert.equal(matches(transcript,[rows[0]]),false,String(mutate));
 }
 for(const patch of [{platform:'darwin'},{modules:'ltm'},{modules:'ltm,asm'},{wave:'extended'},
  {build:'0.0.26'},{version:'17.5.1.5'},{cleanup:false},{productionApproved:true},
  {result:'SIMULATED'},{status:'DISCARDED'},{validationOnly:true},{batches:[]}]){
  const transcript=synthetic();
  Object.assign(transcript.trials[11].result,patch);
  assert.equal(matches(transcript,[rows[2]]),false,JSON.stringify(patch));
 }
});

test('Every platform, profile and wave requires ordered commands, retained deployment, rollback and health samples',()=>{
 for(let i=0;i<12;i++)for(const mutate of [
  a=>a.pop(),a=>a.push(a[0]),a=>a.reverse(),a=>a[1]=a[0],
  (a,b)=>b.digest=hash(extendedSamples[0]),(a,b)=>b.group='other',(a,b)=>b.index=77,
  (a,b)=>b.history.splice(2,1),(a,b)=>b.history.pop(),(a,b)=>b.history[4]='UNCONFIRMED',
  (a,b)=>b.history.reverse(),(a,b)=>b.samples.pop(),(a,b)=>b.samples[2]='B'.repeat(16),
  (a,b)=>b.samples[0]='A'.repeat(15),(a,b)=>b.replayRejected=false,(a,b)=>b.simulated=true
 ]){
  const transcript=synthetic(),batches=transcript.trials[i].result.batches;
  mutate(batches,batches.at(-1));
  assert.equal(matches(transcript,[rows[i%5]]),false,String(mutate));
 }
});

test('Only the local stage 7 pin can lift the hold, never a caller transcript or prior cohort',()=>{
 for(const name of ['extended-106-initial','extended-106-corrections','extended-106-live']){
  const record=JSON.parse(readFileSync(evidence(name),'utf8'));
  assert.equal(matches(record,[rows[0]]),false);
 }
 for(const invalid of [[],rows,synthetic(),[extendedRow(extendedSamples[0])]])
  assert.throws(()=>requireAdditionalQualification(invalid),/ADDITIONAL_UNQUALIFIED/);
 if(!existsSync(evidence('additional-106-live'))){
  for(const row of rows)assert.throws(()=>requireAdditionalQualification([row],synthetic()),/ADDITIONAL_UNQUALIFIED/);
 }else{
  for(const row of rows)assert.equal(requireAdditionalQualification([row]),true);
 }
});

test('each live trial binds both idle controls to matching counters under its own grant',()=>{
 const report=JSON.parse(readFileSync(evidence('additional-106-live')));
 const controls=JSON.parse(readFileSync(evidence('idle-106-http')));
 assert.equal(matchesIdleControls(controls,report),true);
 for(const alter of [c=>c.records.pop(),c=>c.records.reverse(),c=>c.records[0].samples.plain='?'.repeat(16),
  c=>c.deadlineMs++,c=>c.records[0].before.current='1',c=>c.records[0].after.requests='31',
  c=>c.records[0].after.connections='33',c=>c.records[0].grant=c.records[1].grant]){
  const changed=structuredClone(controls);
  alter(changed);
  assert.equal(matchesIdleControls(changed,report),false);
 }
});
