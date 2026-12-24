// Offline only. Issue a list request with no tools/call. All observations below
// are local mock responses, including deliberately inconsistent decisions.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {forecasts,inputs,inputDigest} from './rc88-cross-trial.mjs';
import {selectCases,parseCorpus,recheck} from './ve-corpus.mjs';
import {isInspection} from './rc57-authority.mjs';
import {predictionRequest,predictionReceipt} from '../scripts/rc88-predict.mjs';
import snapshot from '../public/qualification-data.mjs';

const keys=['rc88-cross-asm','rc88-cross-apm'];
const profiles=[{modules:'asm,ltm',reason:'SOFTWARE_UPDATE_STATUS_ONLY'},{modules:'apm,ltm',reason:'RAW_MATCH'}];
const hash=text=>createHash('sha256').update(text).digest('hex');
const engine='a'.repeat(64),evidence='b'.repeat(64);
const entries=inputs();
const offline={...await forecasts(),inputs:inputDigest()};
const request=predictionRequest(true).trimEnd().split('\n').map(s=>JSON.parse(s));
assert.deepEqual(request.slice(0,3).map(r=>r.method),['initialize','notifications/initialized','tools/list']);
const list=spawnSync(process.execPath,['test/ve-protocol.mjs','root','192.0.2.1','/private/synthetic','cross-rc88@192.0.2.1'],
 {encoding:'utf8',timeout:10000,input:request.slice(0,3).map(r=>JSON.stringify(r)+'\n').join('')});
assert.equal(list.status,0);
const mock=[
 [0,'ACCEPTED'],[1,'INPUT_REJECTED'],[1,'SYNTAX_REJECTED'],[1,'MCPD_REJECTED','010716d7'],
 [0,'MONITOR_WARNING'],[0,'INCONCLUSIVE'],[1,'INCONCLUSIVE'],[255,'INCONCLUSIVE']
];
const lines=offset=>entries.map((r,i)=>r.sha256+' '+mock[(i+offset)%mock.length].join(' ')).concat('UNCHANGED');
const transcript=offset=>lines(offset).join('\n')+'\n';
const compact=parsed=>parsed.rows.map(r=>[r.exit,r.status,...r.codes]);
const sample=()=>structuredClone({
 result:'OBSERVED',status:'HOLD',purpose:'ve-cross',version:'17.5.1.6',build:'0.0.25',started:2000,finished:100000,
 engine,evidence,profiles,...offline,reports:keys.map((k,i)=>compact(parseCorpus(transcript(i),k))),
 unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,
 rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false
});
const frame=data=>list.stdout+JSON.stringify({jsonrpc:'2.0',id:3,result:{isError:false,
 content:[{type:'text',text:JSON.stringify(data)}]}})+'\n';
const read=text=>predictionReceipt(text,1900,100100,engine,offline);

test('both fixed scopes pin the same 100 ordered declarations and independent strict browser forecasts',()=>{
 assert.equal(isInspection('cross88'),true);
 assert.equal(isInspection('cross88-write'),false);
 assert.equal(request.length,4);
 assert.deepEqual(request[3],{jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'bigip_lab_cross_rc88',arguments:{}}});
 assert.equal(entries.length,100);
 assert.equal(new Set(entries.map(r=>r.sha256)).size,100);
 assert.equal(offline.inputs,'bc964241692cb20894ba1fda29856095f49560e6e5f5505b4aca655146f9f613');
 assert.equal(offline.inputs,hash(JSON.stringify(entries.map(r=>hash(r.text)))));
 assert.equal(offline.worker,snapshot.engine);
 assert.deepEqual(offline.predictions.map(rows=>['PASS','REVIEW','FAIL'].map(label=>rows.filter(r=>r===label).length)),
  [[27,67,6],[31,63,6]]);
 for(const [i,key] of keys.entries()){
  assert.deepEqual(selectCases(key),entries);
  const report=parseCorpus(transcript(i),key);
  assert.equal(report.proposalVerified,false);
  assert.equal(report.unchanged,true);
  assert.equal(report.provisioned.join(','),profiles[i].modules);
  assert.deepEqual(report.rows.map(r=>r.templateSha256??r.sha256),entries.map(r=>r.sha256));
  assert.deepEqual(report.rows.flatMap((r,j)=>r.templateSha256?[j]:[]),[70]);
  assert.equal(report.rows[70].sha256,undefined);
  // Both paths fail before a transport can be constructed.
  assert.throws(()=>recheck([],key),/Missing prediction binding/);
  assert.throws(()=>recheck([],key,{modules:profiles[1-i].modules}),/Invalid binding/);
 }
});

test('the source parser rejects mismatched identities, row order, incomplete capture and foreign warnings',()=>{
 for(const key of keys){
  for(const corrupt of [
   a=>a.shift(),a=>a.pop(),a=>a.push('UNCHANGED'),a=>a[0]=a[1],
   a=>[a[0],a[1]]=[a[1],a[0]],a=>a[0]=a[0].replace(entries[0].sha256,engine),
   a=>a[0]+=' unexpected',a=>a[2]=entries[2].sha256+' 0 APM_LOG_WARNING',
   a=>a[0]=entries[0].sha256+' 0 MCPD_REJECTED 010716d7',
   a=>a[0]=entries[0].sha256+' 1 MCPD_REJECTED 010716d7 01020036'
  ]){
   const altered=lines(0);
   corrupt(altered);
   assert.throws(()=>parseCorpus(altered.join('\n'),key));
  }
 }
});

test('all allowed compact response forms survive cross-profile disagreement without granting credit',()=>{
 const data=sample();
 // A model pass can have an appliance rejection and vice versa. Keep both.
 for(const [i,predictions] of data.predictions.entries()){
  data.reports[i][predictions.indexOf('PASS')]=[1,'MCPD_REJECTED','01070712'];
  data.reports[i][predictions.indexOf('FAIL')]=[0,'ACCEPTED'];
 }
 const result=read(frame(data));
 assert.deepEqual(result,data);
 assert.equal(result.status,'HOLD');
 assert.ok(!result.deploymentEnabled&&!result.rollbackVerified&&!result.reentryAuthorized);
 assert.doesNotMatch(JSON.stringify(result),/private|192\.0\.2\.|\/Common\/|tmsh|@EPHEMERAL@|admin-dn/i);
});

test('invalid compact rows, unknown states and unbound claims are refused',()=>{
 for(const row of [[],null,{},[0],[0,'ACCEPTED',null],[1,'ACCEPTED'],[0,'MCPD_REJECTED','01020036'],
  [1,'MCPD_REJECTED'],[1,'MCPD_REJECTED',1020036],[1,'MCPD_REJECTED','0102003x'],
  [1,'MCPD_REJECTED','01020036','01020036'],[1,'MONITOR_WARNING'],[0,'APM_LOG_WARNING'],
  [0,'SYNTAX_REJECTED'],[0,'INPUT_REJECTED'],[0,'VERIFIED'],[-1,'INCONCLUSIVE'],
  [256,'INCONCLUSIVE'],['0','INCONCLUSIVE'],[1.5,'INCONCLUSIVE'],[255,'INCONCLUSIVE','private']]){
  const data=sample();
  data.reports[1][99]=row;
  assert.throws(()=>read(frame(data)));
 }
 for(const alter of [
  x=>x.reports.pop(),x=>x.reports[0].pop(),x=>x.reports[1].push([0,'ACCEPTED']),x=>x.reports[0]=null,
  x=>x.profiles.reverse(),x=>x.profiles[1].modules='asm,ltm',x=>x.profiles[0].reason='UNKNOWN',
  x=>x.profiles[1].host='private',x=>x.profiles.pop(),x=>x.reports.push([]),
  x=>x.predictions.reverse(),x=>x.predictions[0].pop(),x=>x.predictions[0][0]='UNVERIFIED',
  x=>x.engine=evidence,x=>x.evidence=engine,x=>x.inputs=engine,x=>x.worker=evidence,
  x=>x.version='21.1',x=>x.build='0.0.26',x=>x.purpose='ve-predictions',x=>x.status='PASS',
  x=>x.result='ERROR',x=>x.quarantines=0,x=>x.unchanged=false,x=>x.validationOnly=false,
  x=>x.deploymentEnabled=true,x=>x.reentryAuthorized=true,x=>x.rollbackVerified=true,
  x=>x.serviceRecoveryVerified=true,x=>x.historicalRecoveryVerified=true,x=>x.exclusiveWriterProven=true,
  x=>x.started=1899,x=>x.finished=100101,x=>x.finished=x.started,x=>x.extra='private'
 ]){
  const data=sample();
  alter(data);
  assert.throws(()=>read(frame(data)));
 }
});

test('a foreign tool, stale capture, malformed envelope or invalid CLI arguments cannot publish cross results',()=>{
 const valid=frame(sample());
 assert.throws(()=>predictionReceipt(valid,1900,100100,engine));
 assert.throws(()=>predictionReceipt(valid,1900,110000,engine,offline));
 for(const bad of [valid+valid,valid.trimEnd(),valid.replace('cross_rc88','predictions_rc88'),
  valid.replace('"id":3','"id":3,"id":3'),valid.replace('"isError":false','"isError":true'),
  valid.replace('"additionalProperties":false','"additionalProperties":true')]){
  assert.throws(()=>read(bad));
 }
 for(const params of [['--cross','private'],['--cross=1','private'],['--cross','--cross','private']]){
  const run=spawnSync(process.execPath,['scripts/rc88-predict.mjs',...params],{encoding:'utf8',timeout:10000});
  assert.equal(run.status,1);
  assert.equal(run.stdout,'');
  assert.doesNotMatch(run.stderr,/private|sqlite|\/tmp\//);
 }
});
