// Local, non-executing qualification plan. Run node test/rc88-service-queue.mjs.
// Deduplication covers only the corrected lab inputs under identical starting
// conditions. No result is transferred to the original warning or another VE.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {cases86} from './rc86-cases.mjs';
import {serviceCriteria} from './rc88-service-criteria.mjs';
import {expectedReviews} from './rc88-review-trial.mjs';
import {projectReviews88} from '../scripts/rc88-evidence.mjs';
import repeat from './rc88-ve-repeat.json' with {type:'json'};

const hash=text=>createHash('sha256').update(text).digest('hex');
const archives=['rc29-traffic','rc30-asm-traffic','rc30-combined-traffic','rc30-firewall-traffic',
 'rc30-ltm-traffic','rc32-traffic','rc41-sites','rc42-enforcement','rc45-ve','rc48-pool',
 'rc49-traffic','rc50-live','rc51-live','rc52-live'];
function checkArchives(inputs){
 // A match here demands manual reconciliation of the tested fixture, scope,
 // service traces and recovery. A similar service name is never sufficient.
 const data=JSON.stringify(archives.map(name=>[name,
  JSON.parse(readFileSync(new URL(name+'.json',import.meta.url),'utf8'))]));
 assert.equal(hash(data),'825cb23abbe8ec5ab1e95e1e2a88c8fcde479ba269675dfec85ec68a892ecdf2');
 for(const {sha256,text} of inputs){
  assert.equal(hash(text),sha256);
  assert.ok(!data.includes(sha256)&&!data.includes(JSON.stringify(text)),'Review a possible exact service result');
 }
 const reports=expectedReviews();
 const {recordedAt,batches,suites,...record}=repeat;
 assert.deepEqual(projectReviews88({...record,reports},Date.parse(recordedAt)),repeat);
 for(const {index,sha256} of inputs){
  assert.equal(reports[0].rows[index].sha256,sha256);
  assert.equal(reports[0].rows[index].status,'ACCEPTED');
 }
}

export async function serviceQueue(){
 const plan=await serviceCriteria(),inputs=cases86();
 checkArchives(inputs);
 assert.equal(repeat.version,plan.version);
 assert.equal(repeat.build,plan.build);
 assert.equal(repeat.suites[0].digest,plan.merge.digest);
 assert.equal(repeat.suites[0].modules,plan.merge.profile);
 assert.ok(Date.parse(repeat.recordedAt)>Date.parse(plan.merge.recordedAt));
 const groups=new Map(),seen=new Set();
 for(const trial of plan.trials){
  const {originalIndex,alternativeIndex,originalDigest,alternativeDigest,modules,task,listener,
   original,corrected,field,checks,alternativeRemoval,flow,matchingMerge,traffic}=trial;
  assert.equal(inputs[originalIndex].sha256,originalDigest);
  assert.equal(inputs[alternativeIndex].sha256,alternativeDigest);
  assert.equal(traffic,'NO_EXACT_RECEIPT');
  assert.equal(trial.status,'REVIEW');
  assert.ok(!seen.has(originalIndex));
  seen.add(originalIndex);
  const key=[plan.version,plan.build,modules,alternativeDigest].join('/');
  const control={alternativeIndex,alternativeDigest,modules,task,listener,corrected,
   alternativeRemoval,matchingMerge,flow,traffic,additionalControl:trial.additionalControl??null};
  if(!groups.has(key))groups.set(key,{control,requests:[]});
  const group=groups.get(key);
  assert.deepEqual(group.control,control,'Conflicting test scope for one corrected declaration');
  group.requests.push({originalIndex,originalDigest,original,field,checks});
 }
 const tests=Array.from(groups.values(),({control,requests})=>({
  ...control,requests,status:'HOLD',requiresLiveTraffic:true,requiresLiveRestoration:true
 }));
 const extra=tests.filter(t=>t.additionalControl==='MULTIPLE_DESTINATIONS').map(t=>({
  forAlternative:t.alternativeIndex,modules:t.modules,status:'SEPARATE_FIXTURE_REQUIRED',
  purpose:'Keep the client fixed and compare limit counters on two destination addresses. The single-address fixture cannot isolate this effect.',
  qualifiesOriginal:false
 }));
 return {version:plan.version,build:plan.build,status:'HOLD',deploymentEnabled:false,
  mergeOnly:{...plan.merge,repeatedAt:repeat.recordedAt},archives,
  originals:seen.size,correctedTests:tests.length,additionalControls:extra.length,
  scope:'Share a corrected trial only for identical build, provisioning, declaration, baseline, topology and service conditions. Re-run if any of these change. Each original warning stays open.',
  prerequisites:plan.prerequisites,tests,extra,restoration:plan.restoration};
}
if(import.meta.main)console.log(JSON.stringify(await serviceQueue(),null,2));
