import {test} from 'node:test';
import assert from 'node:assert/strict';
import {reviews} from '../public/platform-task-review.mjs';
import {assessPairedRun} from '../lib/rc94-results.mjs';
import limits from './rc93-ve-limits.json' with {type:'json'};
import original from './rc94-ve-check-original.json' with {type:'json'};
import handoffs from './rc94-ve-ha-repeat.json' with {type:'json'};

const [provision,management,sync,failover]=reviews;
function run(entry,patch={}){
 const input=structuredClone({...entry.example,...patch});
 const before=structuredClone(input);
 const result=entry.review(input);
 assert.deepEqual(input,before);
 assert.equal(result.module,entry.module);
 assert.equal(result.task,entry.task);
 assert.equal(result.status,result.blockers.length?'BLOCK':'REVIEW');
 assert.ok(result.restore.length);
 for(const field of ['deploymentEnabled','productionApproved','nativeVerified','rollbackVerified'])
  assert.equal(result[field],false);
 return result;
}
function block(entry,patch,match){
 const result=run(entry,patch);
 assert.equal(result.status,'BLOCK');
 assert.match(result.blockers.join(' '),match);
}

test('platform reviews are typed offline plans with no executable or credential fields',()=>{
 assert.deepEqual(reviews.map(e=>[e.module,e.task]),[
  ['sys','Provisioning'],['sys','Management settings'],['cm','Config sync'],['cm','Failover']
 ]);
 for(const entry of reviews){
  const result=run(entry);
  assert.equal(result.status,'REVIEW');
  assert.ok(result.changes.length);
  assert.deepEqual(Object.keys(result).sort(),['module','task','status','changes','warnings','restore','blockers',
   'nativeVerified','rollbackVerified','productionApproved','deploymentEnabled'].sort());
  for(const field of ['password','token','command','rollbackVerified','productionApproved','__proto__'])
   assert.throws(()=>entry.review({...entry.example,[field]:'injected'}));
  for(const input of [null,[],{},'{}',Object.create(entry.example)])assert.throws(()=>entry.review(input));
 }
});

test('RC.93 shortage arithmetic and RC.94 discarded capacity controls never establish license or restoration',()=>{
 const [,[,requiredMiB,availableMiB]]=limits.diskLimitEvents;
 const sample={
  current:{ltm:'nominal',apm:'nominal',asm:'none',afm:'none',cgnat:'none'},
  requested:{afm:'nominal',asm:'nominal',cgnat:'nominal'},licensed:['afm','asm','cgnat','ltm','apm'],
  inUse:['ltm','apm'],requiredMiB,availableMiB
 };
 assert.equal(limits.code,'01071008:3');
 block(provision,sample,/3023 MiB/);
 const {volume,provisioned,licenseVerified,reports}=original.delta;
 assert.equal(provisioned,false);
 assert.equal(licenseVerified,false);
 assert.ok(reports[1].rows.some(([group,level,result])=>group==='afm+asm+cgnat'&&level==='nominal'&&result==='VALIDATED_DISCARDED'));
 const report=run(provision,{...sample,availableMiB:volume.wholeMiB});
 assert.equal(report.status,'REVIEW');
 assert.equal(report.changes.length,3);
 assert.match(report.restore[0],/cgnat to none/);
 assert.match(report.warnings.join(' '),/discarded/);
});

test('provisioning blocks hidden dependencies, omitted preimages, conflicting modules and unverified capacity',()=>{
 block(provision,{requested:{ltm:'none'}},/consumers/);
 block(provision,{requested:{pem:'nominal'}},/absent stanza/);
 block(provision,{licensed:['ltm']},/entitlement/);
 block(provision,{current:{ltm:'nominal',asm:'nominal',swg:'none',urldb:'nominal'},requested:{swg:'minimum'}},/01071ad3/);
 block(provision,{requiredMiB:null},/capacity/);
 block(provision,{requested:{afm:'none'}},/redundant/);
 block(provision,{requested:{afm:'dedicated'}},/Dedicated/);
 for(const key of ['restartWindow','recoveryPoint'])block(provision,{[key]:false},/restart window/);
 for(const patch of [{requested:{vcmp:'nominal'}},{requested:{asm:'custom'}},{inUse:['asm','asm']},
  {availableMiB:-1},{requiredMiB:'ample'},{licensed:['all']},{recoveryPoint:'yes'}])assert.throws(()=>run(provision,patch));
});

test('management checks both return paths, address collisions, static gateway and console recovery',()=>{
 const current=management.example.current;
 assert.match(run(management).restore.join(' '),/192\.0\.2\.10\/24.*192\.0\.2\.1/);
 block(management,{proposed:current},/unchanged/);
 block(management,{consoleReady:false},/console/);
 block(management,{addressChecked:false},/unoccupied/);
 block(management,{reserved:['192.0.2.11']},/reserved/);
 block(management,{controller:'192.0.2.11'},/distinct/);
 block(management,{current:{...current,gateway:null}},/Original.*return route/);
 block(management,{proposed:{...current,gateway:null}},/Proposed.*return route/);
 block(management,{proposed:{address:'192.0.2.11/24',gateway:'198.51.100.1'}},/gateway/);
 for(const ip of ['192.0.2.0','192.0.2.255'])
  block(management,{proposed:{...current,address:ip+'/24'}},/usable host/);
 assert.equal(run(management,{controller:'192.0.2.101',proposed:{...current,gateway:null}}).status,'REVIEW');
 for(const address of ['192.0.2.10/32','192.0.2.15/31','192.0.2.100/00','192.0.2.5','192.0.002.10/24','127.0.0.1/8','224.0.0.1/24','2001:db8::1/64'])
  assert.throws(()=>run(management,{proposed:{...current,address}}));
 assert.throws(()=>run(management,{proposed:{...current,password:'bad'}}));
});

test('configuration sync rejects conflicting edits and never recommends restoring by reverse sync',()=>{
 const result=run(sync);
 assert.match(result.changes[0],/from ve-a to ve-b/);
 assert.match(result.restore.join(' '),/separately.*reverse sync can overwrite/);
 for(const key of ['manual','sourceAuthoritative','trusted','connected','bothSaved','bothBackedUp'])
  assert.equal(run(sync,{[key]:false}).status,'BLOCK');
 for(const state of ['conflict','unknown','pending'])block(sync,{targetState:state},/target changes/);
 block(sync,{sourceState:'clean'},/authoritative/);
 for(const patch of [{target:'VE-A'},{source:'bad name'},{group:'/Common/unsafe;quit'},{sourceState:'fake'}])
  assert.throws(()=>run(sync,patch));
});

test('RC.94 paired summaries distinguish expected reconnects, connected mirrors and an unsettled election',()=>{
 assert.deepEqual(handoffs.map(h=>h.name),['planned','aligned','takeover']);
 for(const trial of handoffs){
  const assessment=assessPairedRun(trial);
  const report=run(failover,{
   mirroring:trial.mirrored?'connected':'off',maxFailedRequests:null,
   measurement:{
    newRequests:trial.fresh.length,failures:trial.fresh.split('X').length-1,
    wrongBackend:trial.fresh.includes('A')||trial.existing.includes('A'),
    recovered:trial.fresh.endsWith('B'),sessionSurvived:trial.same==='1'&&trial.existing==='B'.repeat(122),
    sourceRole:trial.resume?.[0]??'standby',targetRole:trial.resume?.[1]??'active'
   }
  });
  assert.equal(report.status,assessment.problems.length?'BLOCK':'REVIEW');
  if(trial.name==='planned')assert.match(report.warnings.join(' '),/reconnect.*1 new request/);
  if(trial.name==='aligned')assert.equal(report.warnings.length,0);
  if(trial.name==='takeover')assert.match(report.blockers.join(' '),/election.*connection/);
 }
});

test('failover checks continuity only when required or mirrored, while always checking service recovery',()=>{
 const observed={newRequests:10,failures:1,wrongBackend:false,recovered:true,sessionSurvived:false,
  sourceRole:'standby',targetRole:'active'};
 block(failover,{requireContinuity:true},/mirror/);
 block(failover,{mirroring:'unavailable'},/mirror/);
 block(failover,{targetRole:'active'},/standby/);
 block(failover,{inSync:false},/in-sync/);
 block(failover,{measurement:observed,mirroring:'connected'},/connection/);
 block(failover,{measurement:observed,maxFailedRequests:0},/budget/);
 for(const patch of [{wrongBackend:true},{recovered:false},{failures:10},{sourceRole:'active'},{targetRole:'unknown'}])
  assert.equal(run(failover,{measurement:{...observed,...patch}}).status,'BLOCK');
 assert.throws(()=>run(failover,{measurement:{...observed,failures:11}}));
 assert.throws(()=>run(failover,{measurement:{...observed,sessionSurvived:1}}));
});
