// Replay the published controller observations offline. The Linux trial
// digest identifies the exact attended run, independently of today's code.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {matchesCacheReceipts,matchesCacheResult} from './cache107-receipt.mjs';

const source='9822dc0f28212228a311a49ba09a3f90fd2a4e5c';
const trial='35a02002d47b43a1a4eb764a7c2111a84bfeb2598704eb56c63d909c6a46afbe';
const livePin='405613b05264d5da2208f80a1c3a496d6f7c1b7b0bc1ffa23c779544c7bd2674';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
function pinned(name,pin){
 assert.match(pin,/^[a-f0-9]{64}$/);
 const bytes=readFileSync(new URL('../evidence/'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(bytes),pin);
 return JSON.parse(bytes);
}
const interrupted=()=>pinned('cache-107-interrupted','6858f6b0a678ce737db751b7c17694d87166f76ac03e7c70e8725344c74936c0');
const first=()=>pinned('transparent-107-first','7001604d68ba420c4210959942142363963c52e7071cc49844c4c669934547be');
const live=()=>pinned('cache-107-live',livePin);

test('slot 2 interrupted at post-image readback and recovered by removing the copy without proving rollback',()=>{
 const record=interrupted();
 const stable={stability:'STABLE',startup:'STABLE',startupRows:[]};
 const returned={classification:'PROTECTED_FIELDS_ONLY',changedRows:['raw','sslKeys'],before:stable,after:stable};
 assert.deepEqual(record,{
  version:'1.07',source:'269204ee8b56803246caadb3dfe0cfadc6bd9f34',
  grant:'32db63683a8190b0225dea1c16c469b61ebe72124ee64171b1188f9e00b3de04',
  trial:'1d6e5e1bea0b78de2e4748155fef27710509b210b0b01bee83947c12b8a7df04',
  slot:2,disposableCopy:true,boot:{...returned,after:{stability:'STABLE',startup:'UNSTABLE',startupRows:['raw','sslMasked','rest']}},
  exit:87,events:['READY CREATE'],target:{fields:['description'],descriptionMatches:true,remainderMatches:true},
  counts:[{query:'rootNested',matches:0,exactDescription:false},
   ...['common','absolute','rootFull'].map(query=>({query,matches:1,exactDescription:true}))],
  managementRestored:true,rollbackVerified:false,productionApproved:false,
  originalDiskUnchanged:true,savedMatched:true,copyRemoved:true,returned
 });
 assert.equal(matchesCacheReceipts(record),false);
});

function expected(family,scope){
 const key=family==='cache'?'ltm dns cache transparent /Common/studio_cache':'ltm dns cache resolver /Common/studio_resolver';
 return {result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
  modules:'apm,asm,ltm',disposableCopy:true,proposal:sha('create '+key+' description Regional'),
  inverse:sha('delete '+key),events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
  combined:'REJECTED 01020036:3',postStateInverse:'CLEAN',cleanup:true,trafficVerified:false,
  productionApproved:false,deploymentEnabled:false};
}

test('the first transparent cache receipt belongs only to the earlier slot 2 supervisor',()=>{
 const record=first(),older='e9c2bf5fbc0ddfb35343a5518fe3204470e8fbf5cb1a2413f0959f5062b401b2';
 assert.deepEqual(record,{version:'1.07',source:'0b88e627a0ec44050e9ea49cd84f6ae6525bd9df',trial:older,
  trials:[{slot:2,disposableCopy:true,grant:'342b88166a2c0434999429bc6211db7fe231af81b0cfb64774b191f1abb3ff97',
   trial:older,started:1798505521543,finished:1798505626270,managementRestored:true,baselineMatched:true,
   result:expected('cache','f73d66fd67dc9b86ec8460f24b72ac035864977c0811813a8a3920c67e5affd9')}]});
 assert.equal(matchesCacheReceipts(record),false);
 assert.equal(matchesCacheResult('cache',record.trials[0].result),false);
});

function accepted(record){
 return record.source===source&&record.trial===trial&&matchesCacheReceipts(record);
}
test('four committed controller observations cover each cache family once per disposable slot',()=>{
 const record=live(),[prior]=first().trials;
 assert.equal(accepted(record),true);
 assert.ok(prior.finished<record.trials[0].started);
 assert.deepEqual(record.trials.map(r=>r.slot+'/'+r.result.family).sort(),
  ['1/cache','1/resolver','2/cache','2/resolver']);
 const scopes={cache:'9ac1b80ca02527d906d19c3de66a83214b9c7ee08481f6090002739c735acb4c',
  resolver:'ec502c7e5814b79eebce0975a90f3e1c8063843f754a6403dd281d9056446b8c'};
 const grants=new Set([prior.grant,interrupted().grant]);
 for(const {grant,result} of record.trials){
  grants.add(grant);
  assert.deepEqual(result,expected(result.family,scopes[result.family]));
 }
 assert.equal(grants.size,6);
});

test('the live set excludes other supervisors, interrupted work, partial rollback and broader qualification',()=>{
 const record=live(),[prior]=first().trials;
 assert.equal(accepted(record),true);
 for(const change of [
  r=>r.source=first().source,r=>{r.trial=prior.trial;for(const row of r.trials)row.trial=prior.trial},
  r=>r.trials.push(prior),r=>r.trials[0]=interrupted(),r=>r.trials[1].result=prior.result,
  r=>r.trials[0].baselineMatched=false,r=>r.trials[1].managementRestored=false,
  r=>r.trials[2].result.events.pop(),r=>r.trials[3].result.postStateInverse='INCONCLUSIVE',
  r=>r.trials[0].result.combined='CLEAN',r=>r.trials[1].result.trafficVerified=true,
  r=>r.trials[2].result.productionApproved=true,r=>r.trials[3].result.deploymentEnabled=true,
  r=>r.trials[0].platform='linux',r=>r.trials[1].originalDiskUnchanged=true,
  r=>r.serviceVerified=true,r=>r.rollbackVerified=true,r=>r.productionApproved=true
 ]){
  const changed=structuredClone(record);
  change(changed);
  assert.equal(accepted(changed),false,String(change));
 }
});
