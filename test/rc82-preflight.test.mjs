import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {assessEnterprise,assessLocal,installationMetadata} from '../scripts/rc82-preflight.mjs';
import {checks} from '../public/readiness.mjs';

// No original controller, approval service, device, private archive or keys required.
const now=Date.parse('2027-01-01T00:00:00Z');
function sample({busy=false,dispositions=0}={}){
 const ids=checks.map(([id])=>id).filter(id=>id!=='inventory');
 if(busy)ids.push('controller');
 ids.push(dispositions?'archive':'disposition','pending');
 return {
  policyDirectory:'PRESENT_UNVERIFIED',endpointDirectory:'PRESENT_UNVERIFIED',
  defaultNode:'ABSENT',relayUnit:'ABSENT',relayScript:'ABSENT',
  policy:'ABSENT',endpoint:'ABSENT',summary:{at:now,pending:2,quarantined:2,busy,dispositions},
  release:{schema:1,status:'BLOCKED',deploymentEnabled:false,productionReady:false,
   scope:{qualifiedOperations:[]},errors:[],blockers:ids.map(id=>({id,action:'private'})),
   journal:{status:'OBSERVED',total:16,pending:2,queued:0,quarantined:2,controllerHeld:busy,dispositions},
   evidence:[{source:'test/rc81-live.json'}],
   historical:{rc52:{continuity:{status:'HOLD',establishedSessionsVerified:false,attempts:32,failedAttempts:5}},
    rc73:{profiles:[{modules:'asm,ltm',historicalBaselineMatched:false,reason:'SOFTWARE_UPDATE_STATUS_ONLY'}]},
    rc81:{validationOnly:true,rollbackVerified:false,deploymentEnabled:false,batches:20,recordedAt:'2026-01-01T00:00:00.000Z'}}}
 };
}

test('default Studio operator needs no broker, signing policy or second identity',()=>{
 for(const [localPolicy,why] of [['VERIFIED_AND_RELEASED','COMMITTED_RECOVERY_UNVERIFIED'],
  ['BUSY','CONTROLLER_HELD'],['UNAVAILABLE','STUDIO_PAIR_UNAVAILABLE']]){
  const r=assessLocal(sample(),{localPolicy},now);
  assert.equal(r.firstBlocker,why);
  assert.equal(r.authorization,'STUDIO_OPERATOR');
  assert.equal(r.independentApprovalRequired,false);
  assert.equal(r.deploymentEnabled,false);
  assert.ok(!Object.hasOwn(r,'localInstallation'));
 }
});

test('enterprise preflight identifies absent authority and missing proofs without exposing raw data',()=>{
 const data=sample();
 data.release.journal.extra='private';
 data.summary.extra='private';
 const report=assessEnterprise(data,now);
 assert.equal(report.firstBlocker,'TRUST_POLICY_MISSING');
 assert.equal(report.controller.archiveMatches,true);
 assert.equal(report.controller.dispositions,0);
 assert.deepEqual(report.recordedValidationOnly,[{id:'rc81',recordedAt:'2026-01-01T00:00:00.000Z',accepted:20}]);
 assert.ok(report.outstanding.every(g=>g.observation&&g.action));
 assert.deepEqual(report.outstanding.map(g=>g.id),data.release.blockers.map(g=>g.id));
 assert.match(report.outstanding.find(g=>g.id==='continuity').observation,/5 of 32/);
 assert.doesNotMatch(JSON.stringify(report),/private/);
});

test('installed files and a recorded decision cannot release a reservation or a quarantine',()=>{
 for(const [policy,endpoint,busy,reason] of [
  ['PRESENT_UNVERIFIED','ABSENT',false,'BROKER_ENDPOINT_MISSING'],
  ['INVALID_METADATA','PRESENT_UNVERIFIED',false,'INVALID_INSTALLATION'],
  ['PRESENT_UNVERIFIED','PRESENT_UNVERIFIED',false,'INDEPENDENT_BINDING_UNVERIFIED'],
  ['ABSENT','ABSENT',true,'CONTROLLER_HELD']
 ]){
  const report=assessEnterprise({...sample({busy,dispositions:1}),policy,endpoint},now);
  assert.equal(report.firstBlocker,reason);
  assert.equal(report.status,'HOLD');
  assert.equal(report.reentryAuthorized,false);
  assert.equal(report.deploymentEnabled,false);
  assert.equal(report.productionReady,false);
  assert.equal(report.localInstallation.authenticated,false);
  assert.ok(report.outstanding.some(g=>g.id==='archive'));
  assert.ok(!report.outstanding.some(g=>g.id==='disposition'));
 }
});

test('stale, contradictory, incomplete or unsupported observations fail closed',()=>{
 for(const alter of [
  x=>x.summary.at-=10001,x=>x.summary.at++,x=>x.summary.pending++,x=>x.summary.dispositions=2,
  x=>x.release.journal.controllerHeld=true,x=>x.release.journal.dispositions=1,x=>x.release.journal.total=1,
  x=>x.release.blockers.pop(),x=>x.release.errors.push({id:'invalid_snapshot'}),
  x=>x.release.scope.qualifiedOperations.push('anything'),x=>x.release.productionReady=true,
  x=>x.release.historical.rc81.rollbackVerified=true,x=>x.release.evidence.pop(),
  x=>x.release.historical.rc81.recordedAt=new Date(now+1).toISOString(),x=>x.release.historical.rc73.profiles=[],
  x=>x.release.historical.rc81.validationOnly=false,x=>x.policy='APPROVED',x=>x.relayUnit='RUNNING',
  x=>x.policyDirectory='INVALID_METADATA',x=>x.endpointDirectory=undefined
 ]){
  const data=sample();
  alter(data);
  assert.throws(()=>assessEnterprise(data,now));
 }
});

test('operator CLI refuses arbitrary journal paths without echoing them',()=>{
 const script=fileURLToPath(new URL('../scripts/rc82-preflight.mjs',import.meta.url));
 const p=spawnSync(process.execPath,[script,'--journal','private'],{encoding:'utf8',cwd:tmpdir(),timeout:10000});
 assert.equal(p.status,2);
 assert.equal(JSON.parse(p.stdout).stage,'USAGE');
 assert.doesNotMatch(p.stdout+p.stderr,/private/);
});

// Synthetic stat records only. No installation changes or real system reads.
function inspect(overrides={}){
 const paths=[];
 const data=installationMetadata({
  stat(path){
   paths.push(path);
   const change=overrides[path]??{};
   if(change.error)throw Object.assign(Error('private'),{code:change.error});
   const dir=['/etc/insight-studio','/run/insight-studio'].includes(path);
   const socket=path.endsWith('.sock');
   return {uid:0,mode:socket?0o660:dir||path==='/usr/bin/node'?0o755:0o644,size:30,nlink:1,
    isSymbolicLink:()=>false,isDirectory:()=>dir,isSocket:()=>socket,isFile:()=>!dir&&!socket,...change};
  },
  real:path=>overrides[path]?.resolved??path
 });
 return {paths,data,report:assessEnterprise({...sample(),...data},now)};
}

test('unsafe installation parents block inspection of their children',()=>{
 for(const [parent,child,field] of [
  ['/etc/insight-studio','/etc/insight-studio/disposition.json','policy'],
  ['/run/insight-studio','/run/insight-studio/disposition.sock','endpoint']
 ]){
  for(const change of [{uid:1000},{mode:0o775},{mode:0o757},{isDirectory:()=>false},
   {isSymbolicLink:()=>true},{resolved:'/private'},{error:'EACCES'}]){
   const {paths,data,report}=inspect({[parent]:change});
   assert.ok(!paths.includes(child));
   assert.equal(data[field+'Directory'],'INVALID_METADATA');
   assert.equal(report.firstBlocker,'INVALID_INSTALLATION');
   assert.equal(report.localInstallation.authenticated,false);
   assert.doesNotMatch(JSON.stringify(report),/private/);
  }
  const missing=inspect({[parent]:{error:'ENOENT'}});
  assert.ok(!missing.paths.includes(child));
  assert.equal(missing.data[field],'ABSENT');
  assert.equal(missing.report.firstBlocker,field==='policy'?'TRUST_POLICY_MISSING':'BROKER_ENDPOINT_MISSING');
 }
});

test('relay defaults have separate metadata diagnostics and confer no authority',()=>{
 const {report}=inspect();
 const defaults=report.localInstallation.relayDefaults;
 for(const key of ['defaultNode','relayUnit','relayScript'])assert.equal(defaults[key],'PRESENT_UNVERIFIED');
 const {report:other}=inspect({
  '/usr/bin/node':{mode:0o644},
  '/etc/systemd/system/insight-authority-proxy.service':{error:'ENOENT'},
  '/opt/insight-authority-proxy/authority-proxy.mjs':{uid:1000}
 });
 const relay=other.localInstallation.relayDefaults;
 assert.equal(relay.defaultNode,'INVALID_METADATA');
 assert.equal(relay.relayUnit,'ABSENT');
 assert.equal(relay.relayScript,'INVALID_METADATA');
 assert.match(relay.action,/RC75-PROXY/);
 for(const result of [report,other]){
  assert.equal(result.firstBlocker,'INDEPENDENT_BINDING_UNVERIFIED');
  assert.equal(result.localInstallation.authenticated,false);
  assert.equal(result.status,'HOLD');
  assert.equal(result.deploymentEnabled,false);
  assert.equal(result.reentryAuthorized,false);
  assert.equal(result.productionReady,false);
 }
});

test('malformed policy and socket metadata are invalid and unexpected I/O errors propagate',()=>{
 for(const [path,change] of [
  ['/etc/insight-studio/disposition.json',{nlink:2}],
  ['/etc/insight-studio/disposition.json',{size:4097}],
  ['/run/insight-studio/disposition.sock',{mode:0o666}],
  ['/run/insight-studio/disposition.sock',{isSocket:()=>false}]
 ])assert.equal(inspect({[path]:change}).report.firstBlocker,'INVALID_INSTALLATION');
 assert.throws(()=>inspect({'/usr/bin/node':{error:'EIO'}}),{code:'EIO'});
});

test('controller preflight includes repeated and access observations and rejects missing or duplicate records',()=>{
 const data=sample();
 const script=fileURLToPath(new URL('../scripts/release-readiness.mjs',import.meta.url));
 const cli=spawnSync(process.execPath,[script,'--general'],{encoding:'utf8',timeout:10000});
 assert.equal(cli.status,1);
 const {historical,evidence,veEvidence}=JSON.parse(cli.stdout);
 Object.assign(data.release,{historical,evidence,veEvidence});
 const result=assessEnterprise(data,now);
 const rows=result.recordedValidationOnly.filter(row=>/^rc(88|91)/.test(row.id));
 assert.deepEqual(rows.map(r=>r.id),['rc91reviews','rc91ltm','rc91priority','rc91merge','rc88rollback','rc88veRepeat','rc88ve','rc88access','rc88repeat','rc88']);
 assert.equal(rows.reduce((n,r)=>n+r.accepted,0),veEvidence.acceptedExecutions);
 assert.equal(result.deploymentEnabled,false);
 const ref=evidence.find(r=>r.source==='test/rc88-ve-repeat.json');
 evidence.push(ref);
 assert.throws(()=>assessEnterprise(data,now));
 evidence.pop();
 evidence.splice(evidence.indexOf(ref),1);
 assert.throws(()=>assessEnterprise(data,now));
});

test('local preflight distinguishes current sandbox evidence from production admission',()=>{
 const data=sample(),reservation={localPolicy:'VERIFIED_AND_RELEASED'};
 const r={scope:'qa_origin/priority/5-15-5',profiles:['asm,ltm','apm,ltm'],
  committedRollbackVerified:true,liveServiceRecoveryVerified:true};
 data.release.historical.rc94={...r,productionApproved:false,recordedAt:new Date(now-3000).toISOString()};
 const s={...r,closed:now-2000,activeSandboxHolds:0,historicalRecoveryVerified:false,deploymentEnabled:false};
 const historical=data.release.historical;
 historical.ha94=['planned','aligned','takeover'].map((name,i)=>({
  name,status:i===2?'HOLD':'WARNING',established:i===1,newFailures:i===2?6:1,serviceRecovered:true,deploymentEnabled:false
 }));
 historical.workflows94={completed:4};
 const report=assessLocal(data,reservation,now,s);
 const ha=report.outstanding.find(r=>r.id==='continuity');
 assert.match(ha.observation,/without mirroring WARNING .*connected mirrors WARNING .*connected mirrors HOLD/);
 assert.doesNotMatch(ha.action,/uninterrupted/);
 historical.haRepeat94=historical.ha94.slice(0,2);
 assert.throws(()=>assessLocal(data,reservation,now,s));
 delete historical.haRepeat94;
 assert.equal(report.firstBlocker,'PRODUCTION_ADMISSION_REQUIRED');
 assert.equal(report.deploymentEnabled,false);
 assert.equal(report.sandbox,s);
 assert.equal(assessLocal(data,{localPolicy:'BUSY'},now,s).firstBlocker,'CONTROLLER_HELD');
 for(const patch of [{closed:now+1},{closed:now-4000},{profiles:[]},{activeSandboxHolds:1},
   {scope:'different'},{deploymentEnabled:true},{committedRollbackVerified:false}])
  assert.throws(()=>assessLocal(data,reservation,now,{...s,...patch}));
});
