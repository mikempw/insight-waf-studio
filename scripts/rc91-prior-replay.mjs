// Offline audit of three singleton edits. A MATCH is an effective field
// comparison, never evidence that the corresponding stanza was persisted.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {project88,compare88} from './rc88-evidence.mjs';
import {singletons} from '../test/rc46-platform.mjs';
import {checkPriorReceipt} from '../test/rc91-prior-trial.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {settingsRows} from '../public/rc88-settings-draft.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const source=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const pin='f001a47d384cacb6b8b54be262c62b3f4c39964b7acbff794494b222951e1131';
const earlier='f2d6c4a5c1eb0ca88ecd7bd31384d9431eed46322d5221bb7584e98d433bcef5';
const classifier='b7ccacc830e09588892d00f54e32ab1a99f2a2f9b062fd7e4e7588623250c912';
const pairedPin='499793d16387d93e3210bd19b8e0b1dae347e3f379b08b19069b26b83bf326fa';
const binaryPin='2cf2cd85772bd705adcbbe7843516baab97ca6d2dcccf3d0ade7beccf8448489';
const workerPin='d217d2c27c106a884d8602011edc3c22ae07c46f6583da7292e48bc2b7bfc98e';
const profiles=['asm,ltm','apm,ltm'],kinds=['ntp','schedule','analytics'];
const hold={status:'HOLD',blocked:true,eligible:false,rollbackVerified:false,nativeVerified:false,
 freshDeviceEvidence:false,reentryAuthorized:false,deploymentEnabled:false};
const version='17.5.1.6',build='0.0.25';

// Both historical listings must agree. The older ASM-only combined trial
// does not prove an APM transaction, committed rollback, or setting presence.
export function validateReadback(text){
 assert.equal(arguments.length,1);
 assert.ok(typeof text==='string'&&text.length<=32768);
 const normalized=text.replaceAll('\r\n','\n');
 assert.equal(hash(normalized),pin);
 const old=source('test/rc88-transactions-live-3.json');
 assert.equal(hash(old),earlier);
 // The expanded listing shares the transport and parser. Keep the source
 // pinned here. rc88-readback.test.mjs pins the original scripts separately.
 const readback=source('test/rc88-readback.mjs');
 assert.equal(hash(readback),'7ff151543bebaea0f2247366e2331bb532d22ef255b804a1bf0bfd6e5f0d92f9');
 assert.equal(hash(readback.split('\n// The two digests stay inside the controller process.')[0]),classifier);
 const receipt=JSON.parse(normalized),{pair,settings}=receipt;
 assert.deepEqual(project88(pair,settings,settings.finished),receipt);
 assert.equal(compare88(JSON.parse(old),receipt).observations,2);
 assert.ok(settings.finished<=Date.now());
 assert.deepEqual([receipt.version,receipt.build],[version,build]);
 assert.deepEqual(settings.listings.map(r=>r.modules),profiles);
 assert.equal(settings.report.modules,'asm,ltm');
 const listings=settings.listings.map(({modules,settings:s})=>{
  assert.ok(kinds.every(k=>s[k]==='MATCH'));
  assert.equal(s.analyticsStanza,'ABSENT');
  return {modules,effective:{ntp:s.ntp,schedule:s.schedule,analytics:s.analytics},
   stanza:{ntp:'UNKNOWN',schedule:'UNKNOWN',analytics:s.analyticsStanza}};
 });
 return {...hold,version,build,receipt:pin,previous:earlier,finished:settings.finished,
  evidence:settings.evidence,combinedTrialProfile:settings.report.modules,listings};
}

// Stanza shape is recorded separately by this later trial. NONEMPTY alone
// does not say which fields were persisted or what a previous edit changed.
export function validatePriorReadback(text){
 assert.equal(arguments.length,1);
 assert.ok(typeof text==='string'&&text.length<=32768);
 const normalized=text.replaceAll('\r\n','\n');
 assert.equal(hash(normalized),pairedPin);
 const receipt=checkPriorReceipt(JSON.parse(normalized));
 const listings=receipt.reports.map(({modules,effective,stanzas,accepted})=>{
  const visible=fields=>Object.fromEntries(kinds.map(k=>[k,fields[k]]));
  return {modules,effective:visible(effective),stanza:visible(stanzas),accepted};
 });
 return {...hold,version,build,validationOnly:true,receipt:pairedPin,started:receipt.started,
  finished:receipt.finished,evidence:receipt.evidence,listings};
}

function engine(native){
 const worker=source('public/offline-worker.js');
 assert.equal(hash(worker),workerPin);
 if(native)assert.equal(hash(readFileSync('offline/bin/linux-x86_64/bigip-offline')),binaryPin);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(worker,ctx);
 let calls=0;
 const inspect=async(base,change,rollback)=>{
  ctx.result=null;
  await ctx.onmessage({data:{base,change,strict:true,network:'',mode:rollback?9:1,
   target:rollback?version+'\n'+rollback:version}});
  const tx=structuredClone(ctx.result);
  assert.ok(!tx.error);
  if(native){
   const job={operation:'verify',mode:'merge',strict:true,target:version,base,change,rollback};
   const p=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],
    {env:{},input:JSON.stringify(job),timeout:10000,maxBuffer:4194304});
   assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
   assert.deepEqual(JSON.parse(p.stdout),tx);
  }
  calls++;
  const r=tx.change_report;
  assert.deepEqual([tx.mode,tx.target_version,tx.strict,tx.native_verified,tx.network_objects,
   r.mode,r.target,r.strict,r.status,r.forward_status],
   ['merge',version,true,false,0,'merge',version,true,tx.status,tx.forward_status]);
  assert.deepEqual(r.sha256,{baseline:hash(base),proposal:hash(change),network:null,
   rollback:rollback?hash(rollback):tx.status==='PASS'?hash(tx.generated_rollback.script):null});
  for(const gate of [tx.rollback_gate,r.rollback.gate])assert.deepEqual(gate,
   {required:true,source:rollback?'supplied':'generated',status:tx.status==='PASS'?'VERIFIED':'BLOCKED',
    verified:tx.status==='PASS'});
  return tx;
 };
 return {inspect,count:()=>calls};
}

function rejected(tx,name,forward){
 assert.deepEqual([tx.status,tx.forward_status,tx.change_report.decision,tx.manual_rollback.status,
  tx.manual_rollback.matches_baseline,tx.manual_rollback.residual_objects],['FAIL',forward,'BLOCK','FAIL',false,[name]]);
 assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'&&f.level==='FAIL'));
 assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
}

// Exercise both directions on separate, explicitly populated offline snapshots.
// A discarded forward-plus-inverse transaction never proves a committed return.
async function exercise(inspect,modules,kind,name,baseline,prior,change,inverse,wrong){
 const base=baseline+prior;
 const generated=await inspect(base,change);
 assert.equal(generated.status,'PASS',modules+' '+kind+' needs explicit prior support');
 assert.ok(await boundMergeRecovery(generated,base,change));
 assert.equal(generated.generated_rollback.script,inverse);
 const supplied=await inspect(base,change,inverse);
 assert.deepEqual([supplied.status,supplied.forward_status,supplied.manual_rollback.status,
  supplied.manual_rollback.matches_baseline,supplied.manual_rollback.residual_objects],['PASS','PASS','PASS',true,[]]);
 assert.deepEqual(supplied.manual_rollback.steps,[{action:'modify',line:1,object:name,status:'STAGED',step:1}]);
 assert.equal(supplied.coverage.gap_count,0);
 assert.equal(supplied.manual_rollback.coverage.gap_count,0);
 assert.equal(supplied.changes.length,1);
 assert.equal(supplied.changes[0].action,'update');
 assert.equal(supplied.changes[0].object,name);
 // A forward command is not an inverse. An empty or absent stanza cannot
 // supply the effective prior, even when it happens to match a default.
 rejected(await inspect(base,change,wrong),name,'PASS');
 const controls={};
 for(const [label,original] of [['absent',baseline],['empty',baseline+name+' { }\n']]){
  const held=await inspect(original,change);
  assert.deepEqual([held.status,held.change_report.decision,held.generated_rollback.status],['REVIEW','BLOCK','NOT_RUN']);
  assert.ok(held.findings.some(f=>f.code==='OPAQUE'));
  if(kind==='analytics'&&label==='absent')assert.ok(held.findings.some(f=>f.code==='FIRST_USE_RESIDUE'));
  const attempt=await inspect(original,change,inverse);
  rejected(attempt,name,'REVIEW');
  controls[label]={strict:held.status,inverse:attempt.status,restored:false};
 }
 return {synthetic:{baseline:hash(base),proposal:hash(change),inverse:hash(inverse),strict:supplied.status,
  matchesBaseline:supplied.manual_rollback.matches_baseline,wrongInverse:'FAIL'},controls};
}

export async function priorReplay(native=false){
 assert.ok(arguments.length<=1&&typeof native==='boolean');
 const historical=validateReadback(source('test/rc91-ve-priority.json'));
 const observed=validatePriorReadback(source('test/rc91-ve-prior.json'));
 assert.ok(observed.started>historical.finished&&historical.evidence!==observed.evidence);
 const {inspect,count}=engine(native);
 const cases=[];
 for(const [i,{modules,stanza,accepted}] of observed.listings.entries()){
  const older=historical.listings[i];
  assert.equal(older.modules,modules);
  const baseline=modeledBaseline(modules);
  for(const kind of kinds){
   // The description of the explicit prior is assembled from the pinned
   // comparator, never inferred from the absence of a setting in a file.
   const {name,change,prior}=settingsRows.find(s=>s.modules==='asm,ltm'&&s.kind===kind);
   const [,effective,forward,undo]=singletons.get(change.trim());
   assert.equal(prior,name+' { '+effective+' }\n');
   const original=await exercise(inspect,modules,kind,name,baseline,prior,change,undo+'\n',forward+'\n');
   const reverse=await exercise(inspect,modules,kind,name,baseline,change,prior,forward+'\n',undo+'\n');
   const phases=accepted.filter(k=>k.startsWith(kind+'/')).map(k=>k.split('/')[1]);
   assert.deepEqual(phases,['forward','inverse','combined']);
   cases.push({...hold,modules,kind,observedStanza:stanza[kind],historicalStanza:older.stanza[kind],
    effective:observed.listings[i].effective[kind],discarded:phases,
    ...original,reverse});
  }
 }
 return {...hold,version,build,worker:workerPin,historical,observed,cases,
  reports:count(),nativeComparisons:native?count():0};
}

if(import.meta.main){
 const args=process.argv.slice(2);
 assert.ok(args.length===0||(args.length===1&&args[0]==='--native'));
 console.log(JSON.stringify(await priorReplay(args.length===1),null,2));
}
