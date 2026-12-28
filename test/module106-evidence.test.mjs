// Reconcile the recorded disposable-copy survey, committed trials and
// separate idle controls. No guest, controller or test driver is started.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs,{readFileSync} from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {surveyScope,vectors} from './module106-survey.mjs';
import {extendedRow} from '../lib/scoped-model106.mjs';
import {matchesModuleTranscript,matchesModuleControls,requireModuleQualification} from '../lib/module-qualification106.mjs';
import {compareVirtualStatistics} from '../lib/virtual-statistics106.mjs';

const raw=name=>readFileSync(new URL('../evidence/module-106-'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=s=>createHash('sha256').update(s).digest('hex');
const modules='afm,asm,avr,gtm,ltm';
const ids=['dns','cache','resolver','datacenter','gtm-pool','wide-ip','address-list','rule-list',
 'policy','analytics','logging','category','app','dos','bot-strict'];
const fixtures=vectors();
const rows=ids.slice(3,11).map(id=>extendedRow(fixtures.find(([key])=>key===id)[1].at(-1)));

test('both discarded surveys bind the same fifteen vectors and all four combined refusals',()=>{
 const body=raw('survey');
 assert.equal(hash(body),'6eb01545a00572ae42bbcf378c01b8711ec394724390f0119370ff7afa632c40');
 const survey=JSON.parse(body),{reports}=survey;
 assert.equal(surveyScope(),hash(JSON.stringify(fixtures)));
 assert.deepEqual(survey,{version:'1.06',scope:surveyScope(),reports});
 assert.deepEqual(fixtures.map(([id])=>id),ids);
 assert.deepEqual(reports.map(r=>r.slot),[1,2]);
 assert.ok(reports[0].finished<reports[1].started);
 const checks=ids.map(id=>({id,forward:'CLEAN',combined:['cache','resolver','app'].includes(id)?
  'REJECTED 01020036:3':id==='dos'?'REJECTED 01070295:3':'CLEAN'}));
 for(const key of ['grant','trial'])assert.notEqual(reports[0][key],reports[1][key]);
 for(const report of reports){
  const {slot,source,grant,trial,started,finished}=report;
  assert.match(source,/^[a-f0-9]{40}$/);
  for(const digest of [grant,trial])assert.match(digest,/^[a-f0-9]{64}$/);
  assert.ok(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started<finished);
  assert.deepEqual(report,{slot,source,grant,trial,started,finished,disposableCopy:true,managementRestored:true,
   result:{result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',build:'0.0.25',modules,
    validationOnly:true,productionApproved:false,cleanup:true,checks}});
 }
});

test('all eight surveyed shapes match the paired stage 8 histories and fail closed on changed trial evidence',()=>{
 const live=JSON.parse(raw('live'));
 assert.equal(rows.length,8);
 assert.equal(live.trials.length,18);
 assert.equal(live.trials.flatMap(t=>t.result.batches).length,48);
 for(const row of rows)assert.equal(matchesModuleTranscript(live,[row]),true);
 for(const mutate of [
  r=>r.stage=7,r=>r.version='1.0',r=>r.source='0'.repeat(40),r=>r.supervisors[0].count++,
  r=>r.trials.pop(),r=>r.trials[0].slot=2,r=>r.trials[1].grant=r.trials[0].grant,
  r=>r.trials[0].result.modules='asm,ltm',r=>r.trials[0].managementRestored=false,
  r=>r.trials[0].result.batches[0].history.pop(),r=>r.trials.at(-1).result.cleanup=false
 ]){
  const changed=structuredClone(live);
  mutate(changed);
  assert.equal(matchesModuleTranscript(changed,[rows[0]]),false,String(mutate));
 }
});

function checkControls(controls,live){
 const {records}=controls;
 assert.deepEqual(controls,{version:'1.06',source:live.source,idleSeconds:25,deadlineMs:2500,records});
 assert.equal(records.length,18);
 assert.equal(live.trials.length,records.length);
 const keys=new Set(),grants=new Set();
 for(const [index,row] of records.entries()){
  const {slot,grant,result:{platform,wave}}=live.trials[index];
  const {before,after,samples}=row;
  assert.deepEqual(row,{slot,platform,modules,wave,grant,before,after,samples});
  keys.add([slot,platform,wave].join('/'));
  grants.add(grant);
  assert.deepEqual(samples,{plain:'A'.repeat(16),traced:'A'.repeat(16)});
  // The collector checked the boot on both reads. The sanitized grant
  // identifies that shared interval, not an independently observed boot.
  const comparison=compareVirtualStatistics({before,after,samples,beforeEpoch:grant,afterEpoch:grant});
  assert.equal(comparison.status,'MATCH');
  assert.equal(comparison.requestDelta,'32');
  assert.equal(comparison.connectionDelta,'32');
 }
 assert.equal(grants.size,18);
 for(const slot of [1,2])for(const platform of ['win32','linux','docker'])for(const wave of ['global','firewall','reports'])
  assert.ok(keys.has([slot,platform,wave].join('/')));
}

test('each idle observation matches its exact trial and accounts for both ordinary and traced HTTP traffic',()=>{
 const controls=JSON.parse(raw('http')),live=JSON.parse(raw('live'));
 checkControls(controls,live);
 assert.equal(matchesModuleControls(controls,live),true);
 for(const mutate of [
  r=>r.version='1.0',r=>r.source='0'.repeat(40),r=>r.idleSeconds++,r=>r.deadlineMs++,
  r=>r.records.pop(),r=>r.records.reverse(),r=>r.records[1]=r.records[0],
  r=>r.records[0].slot=2,r=>r.records[0].grant=r.records[1].grant,
  r=>r.records[0].platform='other',r=>r.records[0].modules='asm,ltm',r=>r.records[0].wave='other',
  r=>r.records[0].samples.plain='?'.repeat(16),r=>r.records[0].samples.traced='B'.repeat(16),
  r=>r.records[0].before.current='1',r=>r.records[0].after.requests='0',r=>r.records[0].after.connections='0',
  r=>r.records[0].after.requests='33',r=>r.records[0].after.connections='31',
  r=>r.records[0].after.virtual='/Common/other',r=>r.records[0].samples.extra='A'.repeat(16)
 ]){
  const changed=structuredClone(controls);
  mutate(changed);
  assert.throws(()=>checkControls(changed,live),String(mutate));
  assert.equal(matchesModuleControls(changed,live),false,String(mutate));
 }
});

test('each Stage 8 runtime decision requires the pinned HTTP controls in addition to live history',t=>{
 const original=fs.readFileSync,body=raw('http');
 const path=new URL('../evidence/module-106-http.json',import.meta.url).href;
 let contents=body,reads=0;
 const mock=t.mock.method(fs,'readFileSync',(file,...args)=>{
  if(file?.href!==path)return original(file,...args);
  reads++;
  if(contents===null)throw Error('unavailable');
  return contents;
 });
 try{
  syncBuiltinESMExports();
  for(const row of rows)assert.equal(requireModuleQualification([row]),true);
  assert.equal(reads,rows.length);
  // Even harmless alternate formatting must not substitute for the pinned
  // file. Windows checkout line endings are normalized before hashing.
  for(const value of [null,'{',body+' ',body.replace('"requests": "32"','"requests": "31"')]){
   contents=value;
   assert.throws(()=>requireModuleQualification([rows[0]]),/MODULE_UNQUALIFIED/);
  }
  contents=body.replaceAll('\n','\r\n');
  assert.equal(requireModuleQualification([rows[0]]),true);
  assert.equal(reads,rows.length+5);
 }finally{
  mock.mock.restore();
  syncBuiltinESMExports();
 }
});

test('readiness reports only the matching five-module operations when another cohort is missing',async()=>{
 const {spawnSync}=await import('node:child_process');
 const cli=new URL('../scripts/release-readiness.mjs',import.meta.url);
 for(const [missing,count] of [['extended-106-live.json',8],['module-106-http.json',0]]){
  // Simulate a missing file only in the child. Never alter a release input.
  const loader=`
   import {syncBuiltinESMExports} from 'node:module';
   import fs from 'node:fs';
   const read=fs.readFileSync;
   fs.readFileSync=(f,...args)=>{
    if(f?.href?.endsWith('/evidence/${missing}'))throw Error('unavailable');
    return read(f,...args);
   };
   syncBuiltinESMExports();
   await import(${JSON.stringify(cli.href)});`;
  const result=spawnSync(process.execPath,['--input-type=module','-e',loader],
   {cwd:new URL('../',import.meta.url),encoding:'utf8',timeout:30000});
  assert.ok(result.stdout,result.stderr||String(result.error));
  const report=JSON.parse(result.stdout);
  assert.equal(report.status,'HOLD');
  assert.equal(report.productionReady,false);
  assert.equal(report.deploymentEnabled,false);
  assert.deepEqual(report.studioTransactions.moduleProfile.operations,
   rows.slice(0,count).map(({module,task})=>({module,task})));
 }
});
