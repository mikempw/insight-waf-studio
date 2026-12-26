import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {tmpdir} from 'node:os';
import {sha} from '../lib/rc88-saved-config.mjs';
import {mkdtempSync,readFileSync,writeFileSync,symlinkSync,rmSync,unlinkSync} from 'node:fs';
import {makeCheckpoint,checkpoint,checkpointFile,deriveCheckpointKey} from '../lib/rc91-paired-checkpoint.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
const linux={skip:process.platform!=='linux'};
const binding='e'.repeat(64);
const reference=JSON.parse(readFileSync(new URL('./rc91-saved-recovery.json',import.meta.url)));
function sample(offset=0,change=()=>{}){
 const report=structuredClone(reference);
 const first={started:1000+offset,finished:2000+offset,challenge:randomUUID(),resolvers:['NONE','NONE'],
  drift:report.profiles.map(p=>p.drift),bindings:report.profiles.map(({modules},i)=>({host:'192.0.2.'+(i+1),modules,
   snapshot:'17.5.1.6 0.0.25 nominal Standalone'+(' '+'a'.repeat(64)).repeat(3)}))};
 const last={...structuredClone(first),started:3000+offset,finished:4000+offset,challenge:randomUUID()};
 report.started=first.started;
 report.finished=last.finished;
 change(first,last,report);
 return makeCheckpoint(binding,first,last,report);
}
function fixture(t){
 const root=mkdtempSync(tmpdir()+'/rc91-pair-');
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const key=deriveCheckpointKey(randomBytes(32)),a=sample(),b=sample(5000);
 return {root,path:root+'/'+checkpointFile,key,a,b};
}
test('fixed capture and compare request no device, journal, key or override arguments',()=>{
 for(const name of ['capture','compare']){
  assert.equal(isInspection(name+'91'),true);
  const request=JSON.parse(request88(name+'-rc91').trim().split('\n').at(-1));
  assert.deepEqual(request.params,{name:'bigip_lab_'+name+'_rc91',arguments:{}});
  assert.throws(()=>request88(name+'-force-rc91'));
 }
});
test('a fresh exact match is a local reference only and retains historical drift',linux,t=>{
 const {root,path,key,a,b}=fixture(t);
 const capture=checkpoint(root,'capture',key,a,a.finished);
 assert.equal(capture.comparison,'PENDING');
 const raw=readFileSync(path);
 assert.ok(!raw.includes(a.targets[0].snapshot));
 assert.throws(()=>checkpoint(root,'capture',key,b,b.finished));
 const repeat=checkpoint(root,'compare',key,b,b.finished);
 assert.equal(repeat.comparison,'MATCH');
 assert.equal(repeat.compared.length,2);
 assert.ok(repeat.compared.every(r=>r.runningMatched&&r.readbackMatched));
 assert.doesNotMatch(JSON.stringify(repeat),/192\.0|[0-9a-f]{64}|authorized|deployment/i);
 assert.equal(reference.unresolvedDrift,true);
 assert.deepEqual(readFileSync(path),raw);
});
test('full snapshot, visibility and historical labels are never normalized',linux,t=>{
 const {root,key,a}=fixture(t);
 checkpoint(root,'capture',key,a,a.finished);
 for(const mutation of [
  (x,y)=>{for(const r of [x,y])r.bindings[1].snapshot=r.bindings[1].snapshot.replace(/a$/,'f')},
  (x,y,r)=>{r.profiles[1].namespaces['apm profile access']='HIDDEN'},
  (x,y,r)=>{x.drift[1]=y.drift[1]=r.profiles[1].drift='RAW_MATCH'}
 ]){
  const current=sample(5000,mutation),comparison=checkpoint(root,'compare',key,current,current.finished);
  assert.equal(comparison.comparison,'DRIFT');
  assert.ok(comparison.compared[0].runningMatched&&comparison.compared[0].readbackMatched);
 }
});
test('failed file checks, incomplete data and unstable observations cannot be recorded',()=>{
 for(const mutation of [
  (x,y,r)=>{r.profiles[1].saved.files[1]=false},
  (x,y,r)=>{r.profiles[0].settings.ntp='UNKNOWN'},
  (x,y,r)=>{r.profiles[1].namespaces['gtm pool a']='UNKNOWN'},
  (x,y,r)=>{r.deploymentEnabled=true},
  (x,y)=>{y.bindings.reverse()},
  (x,y)=>{y.resolvers[1]='PRESENT'},
  (x,y)=>{y.challenge=x.challenge}
 ])assert.throws(()=>sample(0,mutation));
});
test('refuse substituted files, scopes, credentials, stale data and replayed evidence',linux,t=>{
 const {root,path,key,a,b}=fixture(t);
 const compare=()=>checkpoint(root,'compare',key,b,b.finished);
 assert.throws(compare);
 assert.throws(()=>checkpoint(root,'capture',key,a,a.finished+10000));
 checkpoint(root,'capture',key,a,a.finished);
 for(const changed of [a,{...b,binding:'f'.repeat(64)},{...b,targets:b.targets.toReversed()},
  {...b,challenges:[a.challenges[0],b.challenges[0]]}])
  assert.throws(()=>checkpoint(root,'compare',key,changed,b.finished));
 assert.throws(()=>checkpoint(root,'compare',randomBytes(32),b,b.finished));
 const data=readFileSync(path);
 data[data.length-1]^=1;
 writeFileSync(path,data);
 assert.throws(compare);
 unlinkSync(path);
 symlinkSync(root+'/missing',path);
 assert.throws(compare);
 assert.throws(()=>checkpoint(root,'capture',key,b,b.finished));
});

test('recorded comparison keeps both full matches separate from the historical SSL key difference',()=>{
 const raw=readFileSync(new URL('./rc91-ve-checkpoint.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'8643323965fad26971a73c91d08ea97bd762447c4eccff8d96ea8e7cefcd8048');
 const {capture,compare,source,...hold}=JSON.parse(raw);
 assert.equal(source,'rc91-saved-recovery.json');
 assert.ok(capture.started>reference.finished&&capture.finished>capture.started&&
  compare.started>capture.finished&&compare.finished>compare.started);
 assert.equal(capture.purpose,'checkpoint-capture');
 assert.equal(compare.purpose,'checkpoint-compare');
 assert.deepEqual(capture.checkpoint,{action:'CAPTURED',capturedAt:capture.finished,comparison:'PENDING'});
 assert.deepEqual(compare.checkpoint,{action:'COMPARED',capturedAt:capture.finished,comparison:'MATCH',
  compared:reference.profiles.map(({modules})=>({modules,runningMatched:true,readbackMatched:true}))});
 assert.deepEqual(hold,{status:'HOLD',quarantines:2,unresolvedDrift:true,rollbackVerified:false,deploymentEnabled:false});
 assert.deepEqual(reference.profiles.map(p=>p.drift),['RAW_MATCH','UNEXPLAINED_DRIFT']);
});
