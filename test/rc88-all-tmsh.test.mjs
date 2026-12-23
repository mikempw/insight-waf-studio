// Offline only. Rebuild the expected response format from historical suites.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {allTmshTrial,projectTmsh,compareTmsh} from './rc88-all-tmsh.mjs';
import {batches,prefixScript} from './rc60-prefix.mjs';
import {resumeCases,checkpointCases} from './rc72-resume.mjs';
import {checkedEditorCases} from './rc80-editor.mjs';
import {profileCases} from './rc81-profiles.mjs';
import {networkCases82} from './rc82-network.mjs';
import {additionCases82} from './rc82-additions.mjs';
import prefix from './rc60-live.json' with {type:'json'};

const hash=x=>createHash('sha256').update(x).digest('hex');
const probe=['probe.sh','interactive.sh','transport-probe.sh'].map(name=>
 readFileSync('offline/src/'+name,'utf8')).join('\n');
const plans=[
 [[false,batches],['editor80',checkedEditorCases]],
 [['resume72',resumeCases],['profiles81',profileCases]],
 [['checkpoint72',checkpointCases],['network82',networkCases82],['additions82',additionCases82]]
];
const engine=hash(readFileSync('offline/bin/linux-x86_64/bigip-offline'));
const modules=['asm,ltm','apm,ltm'];
function fixture(partition){
 const commands=[];
 const reports=plans[partition].map(([selector,generate])=>{
  const rows=generate(),lists=selector?rows.map(r=>r.commands):rows;
  commands.push(...lists);
  if(!selector)return structuredClone(prefix);
  return modules.map(name=>({result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:name,
   risk:'REVIEW',explicitTag:'TAG_01070061',unchanged:true,outcome:'VALIDATED_ONLY',
   rollbackVerified:false,deploymentEnabled:false,suite:hash(JSON.stringify(lists)),
   accepted:rows.map(r=>r.id+'/'+r.stage)}));
 });
 const started=1+partition*550000,finished=started+470000;
 return {result:'OBSERVED',status:'HOLD',purpose:'ve-tmsh',version:'17.5.1.6',build:'0.0.25',
  engine,validationOnly:true,unchanged:true,quarantines:2,exclusiveWriterProven:false,
  serviceRecoveryVerified:false,rollbackVerified:false,historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false,partition,inputs:hash(JSON.stringify(commands)),
  reports,batches:commands.length*2,negativeControls:reports.length*2,started,finished,
  recordedAt:new Date(finished).toISOString(),profiles:modules.map((modules,i)=>({modules,
   reason:i?'RAW_MATCH':'SOFTWARE_UPDATE_STATUS_ONLY'})),pairDigest:'d'.repeat(64),
  evidence:'abc'[partition].repeat(64)};
}

test('three ordered pairs reproduce seven historical command suites per VE, counting repeats explicitly',()=>{
 const records=[0,1,2].map(fixture);
 for(const item of records){
  assert.deepEqual(projectTmsh(item,item.finished+1),item);
  assert.ok(Buffer.byteLength(JSON.stringify(item))<8192);
  assert.doesNotMatch(JSON.stringify(item),/\/Common\/|ssh|create ltm|delete |password|secret/i);
 }
 const result=compareTmsh(records);
 assert.deepEqual(records.map(r=>r.batches),[74,68,68]);
 assert.deepEqual(records.map(r=>r.negativeControls),[4,4,6]);
 assert.deepEqual([result.batches,result.negativeControls,result.distinctPerProfile,
  result.distinctNegativeControlsPerProfile],[210,14,87,1]);
 for(const name of ['serviceRecoveryVerified','rollbackVerified','reentryAuthorized','deploymentEnabled'])
  assert.equal(result[name],false);
});

test('scoped sessions reject stale and incomplete captures and never credit unapproved device changes',()=>{
 for(const mutate of [
  r=>r.engine='d'.repeat(64),r=>r.inputs='e'.repeat(64),r=>r.profiles.reverse(),
  r=>r.profiles[0].reason='OTHER',r=>r.status='PASS',r=>r.batches++,r=>r.negativeControls--,
  r=>r.reports.pop(),r=>r.reports[1][1].accepted.reverse(),r=>r.reports[0][1].explicitTag='CLEAN',
  r=>r.reports[0][0].suite='a'.repeat(64),r=>r.reports[0][0].unchanged=false,
  r=>r.rollbackVerified=true,r=>r.serviceRecoveryVerified=true,r=>r.reentryAuthorized=true,
  r=>r.deploymentEnabled=true,r=>r.quarantines=1,r=>r.started=0,r=>r.evidence=r.inputs,
  r=>r.finished=r.started+900001,r=>r.stateDigest='private',r=>r.recordedAt='1970-01-01'
 ]){
  const r=fixture(0);mutate(r);
  assert.throws(()=>projectTmsh(r,r.finished));
 }
 const record=fixture(2);
 assert.throws(()=>projectTmsh(record,record.finished-1));
 assert.throws(()=>projectTmsh(record,record.finished+3600001));
 for(const change of [a=>a.pop(),a=>a.reverse(),a=>a[1]=a[0],a=>a[1].started=a[0].finished,
  a=>a[2].profiles[0].reason='RAW_MATCH',a=>a[2].evidence=a[0].evidence,
  a=>a[1].pairDigest='f'.repeat(64)]){
  const records=[0,1,2].map(fixture);
  change(records);
  assert.throws(()=>compareTmsh(records));
 }
});

test('only the compiled partition number and unchanged validation probe reach paired observation',async()=>{
 for(const invalid of [-1,'1',undefined,NaN,1.2,3])
  await assert.rejects(allTmshTrial(null,null,[],null,[],probe,invalid));
 for(const [i,sections] of plans.entries()){
  await assert.rejects(allTmshTrial(null,null,[],null,[],probe+'\n',i));
  for(const [selector,generate] of sections){
   const script=prefixScript(probe,selector);
   assert.equal(script.match(/^check control /gm).length,1);
   assert.equal(script.match(/^check \d+ /gm).length,generate().length);
   assert.match(script,/TAG_01070061/);
   assert.match(script,/submit cli transaction validate-only/);
   assert.doesNotMatch(script,/save sys config|load sys config|reboot|restart sys/);
  }
 }
});
