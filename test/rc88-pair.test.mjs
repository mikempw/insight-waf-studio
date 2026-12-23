import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {comparePair} from './rc88-pair.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
function sample(){
 const anchor=sha('inventory'),incident=sha('journal');
 const targets=[1,2].map(id=>({id,name:'mock'+id,host:'192.0.2.'+id,mac:'02:00:00:00:00:0'+id,
  modules:id===1?'asm,ltm':'apm,ltm',running:sha('archived'+id)}));
 const mapping=targets.map(t=>t.name+'\n'+t.mac);
 const historical=targets.map(t=>[t.mac,t.modules,'17.5.1.6 0.0.25 nominal Standalone',
  t.running,sha('ltm'+t.id),sha('network'+t.id)].join(' '));
 const previous={challenge:randomUUID(),started:100,finished:200};
 previous.evidence=sha(JSON.stringify([previous.challenge,anchor,incident,historical.map(sha),100,200]));
 const runtime=targets.map(t=>'EMPTY '+t.mac);
 const first=targets.map((t,i)=>historical[i].replace(t.running,i?t.running:sha('status'))+
  '\n'+t.running+(i?' PRESENT':' NONE')+'\nSIGNALS 2 1 0 0 0');
 return {anchor,incident,targets,mapping,previous,first,runtime,last:[...first],challenge:randomUUID(),
  started:300,finished:400};
}
function substitute(input,i,from,to){
 for(const step of ['first','last']){
  assert.ok(input[step][i].includes(from));
  input[step][i]=input[step][i].replace(from,to);
 }
}

test('paired scoped match keeps status-only drift visible and identities private',()=>{
 const input=sample(),result=comparePair(input);
 assert.equal(result.purpose,'prospective-pair');
 assert.equal(result.scopedBaselineMatched,true);
 assert.equal(result.historicalBaselineMatched,false);
 assert.deepEqual(result.profiles.map(p=>p.reason),['SOFTWARE_UPDATE_STATUS_ONLY','RAW_MATCH']);
 assert.equal(result.profiles[0].updateLog.sources,2);
 for(const k of ['started','finished','challenge'])assert.equal(result[k],input[k]);
 for(const k of ['evidence','stateDigest'])assert.match(result[k],/^[a-f0-9]{64}$/);
 const json=JSON.stringify(result);
 for(const secret of [input.anchor,input.incident,input.previous.evidence,sha('status'),sha('network1'),
   ...input.targets.flatMap(t=>[t.mac,t.name,t.host,t.running])])assert.ok(!json.includes(secret));
 substitute(input,0,sha('status'),input.targets[0].running);
 const exact=comparePair(input);
 assert.equal(exact.historicalBaselineMatched,true);
 assert.notEqual(exact.stateDigest,result.stateDigest);
 for(const report of [result,exact]){
  assert.equal(report.status,'HOLD');
  assert.equal(report.quarantines,2);
  for(const k of ['historicalRecoveryVerified','exclusiveWriterProven','serviceRecoveryVerified',
   'reentryAuthorized','deploymentEnabled'])assert.equal(report[k],false);
 }
});

test('fresh challenges and telemetry change evidence while state retains both full digests',()=>{
 const input=sample(),base=comparePair(input);
 assert.deepEqual(comparePair(input),base);
 for(const mutate of [x=>x.challenge=randomUUID(),x=>x.started++,x=>x.finished++,
   ...[0,1].map(i=>x=>substitute(x,i,'SIGNALS 2 1','SIGNALS 2 2'))]){
  const copy=structuredClone(input);
  mutate(copy);
  const changed=comparePair(copy);
  assert.equal(changed.stateDigest,base.stateDigest);
  assert.notEqual(changed.evidence,base.evidence);
 }
 for(const i of [0,1]){
  const copy=structuredClone(input);
  substitute(copy,i,i?copy.targets[i].running:sha('status'),sha('current'+i));
  const changed=comparePair(copy);
  assert.notEqual(changed.stateDigest,base.stateDigest);
  assert.notEqual(changed.evidence,base.evidence);
 }
});

test('reject invalid timing, swapped identities, journal drift and stale historical bindings',()=>{
 for(const mutate of [x=>x.started=x.previous.finished,x=>x.finished=x.started,x=>x.finished=x.started+60000,
   x=>x.started=300.5,x=>x.challenge=x.previous.challenge,x=>x.challenge='invalid',
   x=>x.anchor=sha('other'),x=>x.incident=sha('other'),x=>x.previous.evidence=sha('other'),
   x=>x.mapping.reverse(),x=>x.mapping[0]='other\n'+x.targets[0].mac,x=>x.runtime.reverse(),
   x=>x.targets.reverse(),x=>x.first.pop(),x=>x.runtime.push(''),x=>delete x.targets[1]]){
  const input=sample();
  mutate(input);
  assert.throws(()=>comparePair(input),{message:'Prospective pair comparison failed. Retain both holds.'});
 }
});

test('reject inconsistent or missing samples and unexplained drift on either device',()=>{
 for(const i of [0,1]){
  for(const mutate of [x=>x.last[i]+=' extra',x=>x.runtime[i]='BUSY',x=>x.first[i]='',
    x=>substitute(x,i,'SIGNALS 2 1','SIGNALS 0 1'),x=>substitute(x,i,'17.5.1.6','17.5.1.5'),
    x=>substitute(x,i,x.targets[i].mac,x.targets[1-i].mac),
    x=>substitute(x,i,sha('ltm'+(i+1)),sha('different')),
    x=>substitute(x,i,sha('network'+(i+1)),sha('different')),
    x=>substitute(x,i,x.targets[i].modules,x.targets[1-i].modules),
    x=>{
     if(i)substitute(x,i,x.targets[i].running,sha('new'));
     substitute(x,i,x.targets[i].running,'UNCLASSIFIED');
    }]){
   const input=sample();
   mutate(input);
   assert.throws(()=>comparePair(input),{message:'Prospective pair comparison failed. Retain both holds.'});
  }
 }
});
