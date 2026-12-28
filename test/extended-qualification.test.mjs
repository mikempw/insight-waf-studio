// In-memory transcripts test the gate. They must never be written as evidence.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {extendedSamples} from '../public/extended-operations.mjs';
import {extendedRow} from '../lib/extended-model.mjs';
import {matchesExtendedTranscript,requireExtendedQualification} from '../lib/extended-qualification.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const rows=extendedSamples.map(s=>extendedRow(s));
const evidence=name=>new URL('../evidence/'+name+'.json',import.meta.url);
function synthetic(){
 const trials=[];
 for(const platform of ['linux','win32','docker'])for(const modules of ['asm,ltm','apm,ltm'])for(const wave of ['extended','settings']){
  const started=100*trials.length+1;
  const batches=(wave==='extended'?extendedSamples.slice(0,2):extendedSamples.slice(2)).map((command,index)=>({
   group:wave,index,digest:hash(command),samples:Array(4).fill('AAAAAAAAAAAAAAAA'),
   history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],replayRejected:true
  }));
  trials.push({grant:hash(platform+'/'+modules+'/'+wave),trial:hash('synthetic'),started,finished:started+50,
   managementRestored:true,baselineMatched:true,
   result:{status:'OBSERVED',result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',
    wave,platform,modules,batches,productionApproved:false,cleanup:true}});
 }
 return {version:'1.06',stage:6,source:'a'.repeat(40),trials};
}

test('both waves of all six matching pairs cover the exact sample list and only canonical typed shapes',()=>{
 const record=synthetic();
 assert.ok(rows.length>0);
 for(const [i,row] of rows.entries()){
  assert.equal(row.command,extendedSamples[i]);
  assert.equal(matchesExtendedTranscript(record,[row]),true);
  assert.equal(matchesExtendedTranscript(record,[{module:row.module,task:row.task,command:row.command}]),false);
  for(const patch of [{module:'other'},{task:'other'},{object:'/Common/not_the_object'},{value:'unrelated'},
   {create:!row.create},{extension:false},{key:'other'},{kind:'other'},{untrusted:true},
   {command:' '+row.command},{command:row.command+'\n'+row.command},{command:row.command+'; list sys provision'}]){
   assert.equal(matchesExtendedTranscript(record,[{...row,...patch}]),false);
  }
 }
 for(const invalid of [null,[],new Array(1),[null],[{}],rows,[rows[0],rows[0]],[rows[0],{command:'unknown'}]]){
  assert.equal(matchesExtendedTranscript(record,invalid),false);
 }
 const alternate=rows.map(row=>{
  if(!row.object?.startsWith('/Common/'))return null;
  try{return extendedRow(row.command.replace(row.object,'/Common/fresh_name'))}catch{return null}
 }).find(row=>row&&row.object==='/Common/fresh_name');
 assert.ok(alternate);
 assert.ok(matchesExtendedTranscript(record,[alternate]));
});

test('the public gate never accepts caller evidence or a discarded validation survey',()=>{
 for(const name of ['extended-106-initial','extended-106-corrections','studio-106-mixed','studio-106-browser']){
  const report=JSON.parse(readFileSync(evidence(name),'utf8'));
  assert.equal(matchesExtendedTranscript(report,[rows[0]]),false);
 }
 assert.throws(()=>requireExtendedQualification([]),/EXTENDED_UNQUALIFIED/);
 assert.throws(()=>requireExtendedQualification(synthetic()),/EXTENDED_UNQUALIFIED/);
 if(!existsSync(evidence('extended-106-live'))){
  assert.throws(()=>requireExtendedQualification([rows[0]],synthetic()),/EXTENDED_UNQUALIFIED/);
 }else{
  for(const row of rows)assert.equal(requireExtendedQualification([row]),true);
 }
});

test('missing, duplicate, unsynchronized or mixed build records cannot qualify a shape',()=>{
 const ok=synthetic();
 for(const mutate of [
  r=>r.stage=5,r=>r.version='1.0',r=>r.source='unknown',r=>r.validationOnly=true,
  r=>r.trials.pop(),r=>r.trials.push(r.trials[0]),r=>r.trials[2].result=r.trials[0].result,
  r=>r.trials[1].started=r.trials[0].finished,r=>r.trials[2].finished=r.trials[2].started,
  r=>r.trials[3].grant=r.trials[1].grant,r=>r.trials[5].trial=hash('other build'),
  r=>r.trials[4].managementRestored=false,r=>r.trials[3].baselineMatched=false,
  r=>r.trials[0].trial='missing',r=>r.trials[1].grant=null
 ]){
  const record=structuredClone(ok);
  mutate(record);
  assert.equal(matchesExtendedTranscript(record,[rows[0]]),false,String(mutate));
 }
 for(const patch of [{version:'17.5.1.5'},{build:'0.0.26'},{modules:'ltm'},{platform:'darwin'},
  {result:'SIMULATED'},{status:'DISCARDED'},{productionApproved:true},{cleanup:false},
  {wave:'mixed'},{batches:[]},{validationOnly:true}]){
  const record=structuredClone(ok);
  Object.assign(record.trials[5].result,patch);
  assert.equal(matchesExtendedTranscript(record,[rows[0]]),false,JSON.stringify(patch));
 }
});

test('each operation must commit, restore, refuse replay and preserve every sentinel sample',()=>{
 const probes=[
  (a,b)=>a.pop(),(a,b)=>a.push(b),(a,b)=>b.index=88,(a,b)=>b.group='core',
  (a,b)=>b.digest=hash('substitute command'),(a,b)=>b.replayRejected=false,
  (a,b)=>b.samples.splice(2,1),(a,b)=>b.samples[1]='B'.repeat(16),(a,b)=>b.samples[3]='A'.repeat(15),
  (a,b)=>b.history.splice(2,1),(a,b)=>b.history.pop(),(a,b)=>b.history[4]='UNCONFIRMED',
  (a,b)=>b.history.reverse(),(a,b)=>b.validationOnly=true
 ];
 if(rows.length>1)probes.push(a=>a.reverse(),a=>a[1]=a[0]);
 for(let i=0;i<6;i++)for(const mutate of probes){
  const record=synthetic(),batches=record.trials[i].result.batches;
  mutate(batches,batches.at(-1));
  assert.equal(matchesExtendedTranscript(record,[rows[0]]),false,String(mutate));
 }
});
