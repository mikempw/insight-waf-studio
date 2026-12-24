import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,createHash} from 'node:crypto';
import {comparePair} from './rc88-pair.mjs';
import {assertArchiveSamples,prospectiveReceipt,compareProspective,compareArchivedProspective} from '../lib/rc88-prospective.mjs';
import {validateArchiveManifest} from '../scripts/rc88-vm-backup.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const pin=x=>sha(JSON.stringify(x));
// Feed the real RC88 reader's comparison routine simulated configured and
// runtime output. No controller, signed decision or lock is synthesized.
const anchor=sha('inventory'),incident=sha('history');
const targets=[1,2].map(id=>({id,host:'192.0.2.'+id,name:'private-'+id,mac:'02:00:00:00:00:0'+id,
 modules:id===1?'asm,ltm':'apm,ltm',running:sha('before'+id)}));
const mapping=targets.map(t=>t.name+'\n'+t.mac),runtime=targets.map(t=>'EMPTY '+t.mac);
const lines=targets.map(t=>[t.mac,t.modules,'17.5.1.6 0.0.25 nominal Standalone',t.running,
 sha('ltm'+t.id),sha('network'+t.id)].join(' '));
const previous={challenge:randomUUID(),started:100,finished:300};
previous.evidence=pin([previous.challenge,anchor,incident,lines.map(sha),100,300]);
function sample(started,raw=sha('status'),count=0){
 const first=targets.map((t,i)=>lines[i].replace(t.running,i?t.running:raw)+'\n'+
  t.running+(i?' PRESENT':' NONE')+'\nSIGNALS 2 '+count+' 0 0 0');
 return comparePair({challenge:randomUUID(),anchor,incident,previous,targets,mapping,first,last:[...first],
  runtime,started,finished:started+23000});
}
const pair=(at,raw)=>[sample(at,raw),sample(at+25000,raw,1)];
const receipt=(at,raw)=>prospectiveReceipt(pair(at,raw),at+48000);
const denied=fn=>assert.throws(fn,/Prospective evidence unconfirmed. Retain both holds./);
test('archive pairs allow an older thirty-minute capture without minting fresh baseline evidence',()=>{
 const samples=[sample(1000),sample(1778000,undefined,1)],state=samples[0].stateDigest;
 assert.equal(assertArchiveSamples(samples,state,1801000),undefined);
 assert.equal(assertArchiveSamples(samples,state,3602000),undefined);
 denied(()=>prospectiveReceipt(samples,1801000));
 denied(()=>assertArchiveSamples(samples,state,1800999));
 denied(()=>assertArchiveSamples(samples,sha('different')));
 for(const change of [
  s=>s.pop(),s=>s.reverse(),s=>s[1].finished++,s=>s[0].finished=s[0].started+60000,
  s=>s[1].started=s[0].finished,s=>s[1].challenge=s[0].challenge,s=>s[1].evidence=s[0].evidence,
  s=>s[1].stateDigest=sha('drift'),s=>s[0].purpose='empty-lab-baseline',
  s=>s[1].historicalBaselineMatched=true,s=>s[0].deploymentEnabled=true,
  s=>s[0].quarantines=0,s=>s[1].reentryAuthorized=true,s=>s[0].extra=true,
  s=>s[1].profiles.reverse(),s=>s[1].profiles[0].resolvers='PRESENT',
  s=>s[1].profiles[0].updateLog.tlsErrors=10,s=>s[0].profiles[1].reason='UNKNOWN'
 ]){
  const edited=structuredClone(samples);
  change(edited);
  denied(()=>assertArchiveSamples(edited,state));
 }
});
test('VM manifest checks both capture times, canonical JSON and held observations even when the supplied pin matches',()=>{
 const samples=pair(1000),id=randomUUID();
 const meta={schema:1,id,inventory:anchor,history:incident,state:samples[0].stateDigest,files:[{},{}],samples};
 const data=Buffer.from(JSON.stringify(meta)),capture={started:1000,finished:49000};
 const verify=(bytes,window=capture)=>validateArchiveManifest(bytes,id,sha(bytes),window);
 assert.equal(verify(data).base.state,meta.state);
 assert.throws(()=>validateArchiveManifest(data,id,sha('another')));
 assert.throws(()=>validateArchiveManifest(data,randomUUID(),sha(data)));
 assert.throws(()=>verify(data,{...capture,started:999}));
 assert.throws(()=>verify(data,{...capture,finished:49001}));
 assert.throws(()=>verify(Buffer.from(data.toString().replace('{"schema":1','{"schema":0,"schema":1'))));
 for(const patch of [{state:sha('drift')},{samples:[samples[0],samples[0]]},{files:[{}]},{extra:true}])
  assert.throws(()=>verify(Buffer.from(JSON.stringify({...meta,...patch}))));
});
function held(value){
 assert.equal(value.status,'HOLD');
 assert.equal(value.quarantines,2);
 for(const key of ['historicalRecoveryVerified','exclusiveWriterProven','serviceRecoveryVerified',
  'rollbackVerified','reentryAuthorized','deploymentEnabled'])assert.equal(value[key],false);
}

test('four distinct matching pair samples stay held and only aggregate comparison data is published',()=>{
 for(const raw of [sha('status'),targets[0].running]){
  const samples=pair(1000,raw),first=prospectiveReceipt(samples,49000),second=receipt(51000,raw);
  samples[0].profiles[0].reason='untrusted';
  const result=compareProspective(first,second,100000);
  for(const report of [first,second,result]){
   held(report);
   assert.equal(report.historicalBaselineMatched,raw===targets[0].running);
  }
  assert.equal(result.stateMatched,true);
  assert.equal(result.archived,false);
  assert.equal(result.profiles[0].reason,raw===targets[0].running?'RAW_MATCH':'SOFTWARE_UPDATE_STATUS_ONLY');
  const published=JSON.stringify(result);
  for(const value of [anchor,incident,raw,first.evidence,second.evidence,first.stateDigest,
    ...targets.flatMap(t=>[t.name,t.host,t.mac]),...[...first.samples,...second.samples].flatMap(s=>[s.challenge,s.evidence])]){
   assert.ok(!published.includes(value));
  }
  assert.doesNotMatch(published,/updateLog|resolvers|samples|stateDigest/);
 }
});

test('unknown or changing profiles, contradictions, invalid counters, gaps and replay are rejected',()=>{
 const base=pair(1000);
 for(const change of [
  p=>p.pop(),p=>p.reverse(),p=>p.push(p[0]),p=>delete p[1],p=>p[0].profiles.reverse(),
  p=>p[1].profiles[1].reason='UNEXPLAINED_DRIFT',p=>p[0].profiles[1].resolvers='NONE',
  p=>p[0].profiles[0].updateLog.sources=20,p=>p[0].profiles[0].updateLog.tlsErrors=1,
  p=>p[0].profiles[0].updateLog.raw='private',p=>p[0].profiles[0].historicalBaselineMatched=true,
  p=>p[0].challenge=p[1].challenge,p=>p[0].evidence=p[1].evidence,
  p=>p[0].stateDigest=sha('different'),p=>p[0].evidence=[p[0].evidence],
  p=>p[0].started=0,p=>p[0].finished=p[0].started+60000,p=>p[1].started=p[0].finished,
  p=>{p[1].started=120000;p[1].finished=121000},
  p=>p[1].deploymentEnabled=true,p=>p[1].reentryAuthorized=true,p=>p[1].exclusiveWriterProven=true,
  p=>p[0].serviceRecoveryVerified=true,p=>p[0].runtimeObjects=1,p=>p[0].quarantines=0,
  p=>p[0].historicalBaselineMatched=true,p=>p[1].scopedBaselineMatched=false,
  p=>p[1].version='21.1',p=>p[1].build='0.0.26',p=>p[1].status='PASS'
 ]){
  const copies=structuredClone(base);
  change(copies);
  denied(()=>prospectiveReceipt(copies,copies[1]?.finished??49000));
 }
 for(const now of [48999,59001,NaN,49999.5])denied(()=>prospectiveReceipt(base,now));
});

test('cross-window substitution, replay and changed full raw state never pass live comparison',()=>{
 const first=receipt(1000),second=receipt(51000);
 for(const change of [x=>x.evidence=sha('other'),x=>x.samples[1].evidence=sha('other'),
  x=>x.samples[0].profiles[0].updateLog.sources=3,x=>x.profiles[0].modules='ltm',
  x=>x.samples.reverse(),x=>x.rollbackVerified=true,x=>x.unexpected='private',x=>x.historicalRecoveryVerified=true]){
  const bad=structuredClone(second);
  change(bad);
  denied(()=>compareProspective(first,bad,100000));
 }
 for(const key of ['challenge','evidence']){
  const reused=pair(51000);
  reused[0][key]=first.samples[1][key];
  const repeated=prospectiveReceipt(reused,99000);
  denied(()=>compareProspective(first,repeated,100000));
  denied(()=>compareArchivedProspective(first,repeated,pin(first),100000));
 }
 denied(()=>compareProspective(first,first,49000));
 denied(()=>compareProspective(first,receipt(49000),97000));
 denied(()=>compareProspective(first,receipt(51000,sha('different status')),99000));
 denied(()=>compareProspective(first,second,109001));
});

test('a pinned old candidate is for drift comparison only and never refreshes the old sample',()=>{
 const first=receipt(1000),archivedPin=pin(first),same=receipt(4000000),now=same.finished;
 const changed=receipt(4000000,targets[0].running);
 denied(()=>compareProspective(first,same,now));
 for(const invalid of [undefined,null,[archivedPin],pin(same),'not a pin'])
  denied(()=>compareArchivedProspective(first,same,invalid,now));
 const reordered={samples:first.samples,...first};
 denied(()=>compareArchivedProspective(reordered,same,archivedPin,now));
 denied(()=>compareArchivedProspective(first,same,archivedPin,now+10001));
 for(const second of [same,changed]){
  const result=compareArchivedProspective(first,second,archivedPin,now);
  held(result);
  assert.equal(result.archived,true);
  assert.equal(result.started,first.started);
  assert.equal(result.finished,second.finished);
  assert.equal(result.stateMatched,second===same);
  assert.equal(result.historicalBaselineMatched,second===changed);
 }
});

test('malformed containers and hidden data cannot reach receipt serialization',()=>{
 let reads=0;
 for(const mutate of [
  s=>Object.defineProperty(s,'0',{get(){reads++;return null}}),
  s=>Object.defineProperty(s[0].profiles[1],'modules',{get(){reads++;return 'apm,ltm'}}),
  s=>s[0]=new Proxy(s[0],{get(){reads++;return null}}),
  s=>Object.defineProperty(s[1],'toJSON',{value:()=>{reads++;return {}}}),
  s=>s[0].profiles[Symbol('hidden')]=true
 ]){
  const samples=pair(1000);
  mutate(samples);
  denied(()=>prospectiveReceipt(samples,49000));
 }
 assert.equal(reads,0);
});

import {approval,reviewResult} from '../scripts/rc88-sandbox-review.mjs';

test('administrator comparison is short-lived and bound to controller, inventory, prior sample and journal',()=>{
 const at=200000,owner={uid:0,isFIFO:()=>true,nlink:1};
 const raw='RC88_PAIR_COMPARE 1000 '+at+' '+anchor+' '+sha('prior')+' '+incident+'\n';
 const call=(text=raw,stat=owner,now=at)=>approval(text,stat,1000,anchor,sha('prior'),incident,now);
 assert.equal(call(),at);
 for(const text of [raw.trim(),raw+raw,raw.replace('COMPARE','APPLY'),raw.replace('1000','1001'),
  raw.replace(anchor,incident),raw.replace(incident,anchor),raw.replace(sha('prior'),anchor)]){
  assert.throws(()=>call(text));
 }
 for(const field of [{uid:1000},{isFIFO:()=>false},{nlink:2}])assert.throws(()=>call(raw,{...owner,...field}));
 for(const time of [at-1,at+30000])assert.throws(()=>call(raw,owner,time));
});

test('approved comparison requires a matching journal restore and stable VE pair and cannot unlock either target',()=>{
 const prior=receipt(1000),first=receipt(53000),last=receipt(105000);
 const summary={quarantined:2,dispositions:0,controllerHolds:0,rehearsals:16,watermark:900,events:109};
 const before={summary,binding:{inventory:anchor,journalDigest:incident}};
 const drill={mode:'drill',...summary,journalRestoreChecked:true,reviewRequired:true,backupRetained:false,
  reentryAuthorized:false,deploymentEnabled:false};
 const input={before,after:structuredClone(before),prior,pin:pin(prior),first,last,approved:51000,now:153000,drill};
 const report=reviewResult(input);
 held(report);
 assert.equal(report.observations,4);
 assert.equal(report.journalRestoreChecked,true);
 for(const privateValue of [anchor,incident,input.pin,first.stateDigest])assert.ok(!JSON.stringify(report).includes(privateValue));
 for(const change of [x=>x.after.summary.events++,x=>x.drill.events++,x=>x.drill.reentryAuthorized=true,
  x=>x.drill.journalRestoreChecked=false,x=>x.approved=x.first.finished,x=>x.pin=incident,
  x=>x.last=x.first,x=>x.now+=10001,x=>x.last=receipt(105000,sha('changed'))]){
  const copy=structuredClone(input);
  change(copy);
  assert.throws(()=>reviewResult(copy));
 }
});
