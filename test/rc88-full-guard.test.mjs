// Seven fixed scopes. The child processes only list tools or receive invalid
// CLI arguments. No attended controller, SSH connection or device is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fullForecast} from './rc88-full-trial.mjs';
import {selectCases,parseCorpus,recheck} from './ve-corpus.mjs';
import {predictionRequest,predictionReceipt} from '../scripts/rc88-predict.mjs';
import {isInspection} from './rc57-authority.mjs';
import index from '../public/rc88-mcpd-index.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
const modules=['asm,ltm','apm,ltm'];
const keys=part=>['asm','apm'].map(m=>'rc88-full-'+m+'-'+part);
const parts=[0,1,2,3,4,5,6],count=n=>n===6?189:194;
const engine='a'.repeat(64),evidence='b'.repeat(64);
const scope=part=>'bigip_lab_full_rc88_'+part;
const toolList=(part,init)=>spawnSync(process.execPath,['test/ve-protocol.mjs','root','192.0.2.1',
 '/private/mock','full-rc88-'+part+'@192.0.2.1'],{encoding:'utf8',timeout:10000,input:init});
const init=predictionRequest().split('\n').slice(0,3).join('\n')+'\n';
assert.deepEqual(init.trim().split('\n').map(s=>JSON.parse(s).method),['initialize','notifications/initialized','tools/list']);
const output=[],forecasts=[];
for(const part of parts){
 const listed=toolList(part,init);
 assert.equal(listed.status,0);
 output.push(listed.stdout);
 forecasts.push(await fullForecast(part));
}

const rotate=[[0,'ACCEPTED'],[1,'SYNTAX_REJECTED'],[1,'INPUT_REJECTED'],
 [1,'MCPD_REJECTED','01020036'],[0,'INCONCLUSIVE'],[255,'INCONCLUSIVE']];
const warning=(part,i)=>part===2&&[162,163].includes(i)?'MONITOR_WARNING':
 part===5&&i>=70&&i<=73?'APM_LOG_WARNING':null;
function transcript(part,key,offset){
 return selectCases(key).map(({sha256},i)=>{
  const token=warning(part,i);
  const row=token?[0,token]:rotate[(i+offset)%rotate.length];
  return sha256+' '+row.join(' ');
 }).concat('UNCHANGED');
}
function sample(part){
 const reports=keys(part).map((key,i)=>{
  const captured=parseCorpus(transcript(part,key,i).join('\n'),key);
  assert.equal(captured.provisioned.join(','),modules[i]);
  assert.equal(captured.unchanged,true);
  return captured.rows.map(r=>[r.exit,r.status,...r.codes]);
 });
 return structuredClone({result:'OBSERVED',status:'HOLD',purpose:'ve-full',version:'17.5.1.6',build:'0.0.25',
  started:2000,finished:100000,engine,evidence,...forecasts[part],reports,
  profiles:modules.map((modules,i)=>({modules,reason:i?'RAW_MATCH':'SOFTWARE_UPDATE_STATUS_ONLY'})),
  unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,
  rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
}
const frame=(n,r)=>output[n]+JSON.stringify({jsonrpc:'2.0',id:3,
 result:{isError:false,content:[{type:'text',text:JSON.stringify(r)}]}})+'\n';
const read=(n,text)=>predictionReceipt(text,1900,100100,engine,forecasts[n]);

test('fixed partitions cover every reviewed VE declaration once per profile in the exact input order',()=>{
 assert.equal(isInspection('full88'),true);
 assert.equal(isInspection('full88-write'),false);
 const order=[],templates=[],warnings=[];
 for(const part of parts){
  const request=predictionRequest(true,part);
  assert.ok(request.startsWith(init));
  assert.deepEqual(JSON.parse(request.slice(init.length)),{jsonrpc:'2.0',id:3,method:'tools/call',
   params:{name:scope(part),arguments:{}}});
  const tools=JSON.parse(output[part].trimEnd().split('\n').at(-1)).result.tools;
  assert.equal(tools.length,1);
  assert.equal(tools[0].name,scope(part));
  assert.deepEqual(tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false});
  const [asm,apm]=keys(part),rows=selectCases(asm);
  assert.deepEqual(rows,selectCases(apm));
  assert.equal(rows.length,count(part));
  const plan=forecasts[part];
  assert.equal(plan.part,part);
  assert.equal(plan.worker,index.engine);
  assert.equal(plan.inputs,digest(JSON.stringify(rows.map(r=>digest(r.text)))));
  assert.deepEqual(plan.predictions.map(r=>r.length),[count(part),count(part)]);
  assert.ok(plan.predictions.flat().every(status=>['PASS','REVIEW','FAIL'].includes(status)));
  for(const [i,r] of rows.entries()){
   assert.equal(r.index,order.length);
   assert.equal(r.sha256,digest(r.text));
   assert.ok(!/['\r\0]|\bvcmp\b/i.test(r.text));
   if(r.text.includes('@EPHEMERAL@'))templates.push(r.index);
   const token=warning(part,i);
   if(token){
    warnings.push(r.index);
    assert.ok(index.rows.some(x=>x[3]===r.sha256&&x[6]===token));
   }
   order.push(r.sha256);
  }
  for(const [i,key] of keys(part).entries()){
   assert.throws(()=>recheck([],key),/Missing prediction binding/);
   assert.throws(()=>recheck([],key,{modules:modules[1-i]}),/Invalid binding/);
  }
 }
 assert.equal(new Set(order).size,1353);
 assert.equal(digest(JSON.stringify(order)),'1d1f3bf262a759baed6b716c8831b8c5983e816d2cf02fe1bd2928240599598f');
 assert.deepEqual(templates,[2,1058]);
 assert.deepEqual(warnings,[550,551,1040,1041,1042,1043]);
});

test('retain opposed decisions, warnings and unknown outcomes with both holds across all seven receipt shapes',()=>{
 for(const n of parts){
  const data=sample(n);
  const result=read(n,frame(n,data));
  assert.deepEqual(result,data);
  assert.notDeepEqual(result.reports[0],result.reports[1]);
  assert.equal(result.reports.flat().length,2*count(n));
  assert.equal(result.status,'HOLD');
  assert.ok(!result.reentryAuthorized&&!result.deploymentEnabled&&!result.rollbackVerified);
  assert.doesNotMatch(JSON.stringify(result),/private|\/Common\/|@EPHEMERAL@|192\.0\.2\.|tmsh|password/i);
  // Exercise the largest allowed compact outcome at every position, including
  // JSON-RPC quoting and the duplicated status fields for both profiles.
  const largest=sample(n);
  largest.reports=largest.reports.map(rows=>rows.map(()=>[1,'MCPD_REJECTED','010716d7']));
  const maximal=frame(n,largest);
  assert.ok(Buffer.byteLength(maximal)<32768);
  assert.deepEqual(read(n,maximal),largest);
  assert.throws(()=>read(n,maximal.replace('OBSERVED','X'.repeat(32768))));
  assert.throws(()=>read(n,maximal+maximal));
 }
});

test('reject truncation, surplus results, profile or partition substitution and unauthorized assertions',()=>{
 for(const part of parts){
  const original=sample(part),next=(part+1)%7;
  assert.throws(()=>read(next,frame(part,original)));
  assert.throws(()=>read(next,frame(next,original)));
  assert.throws(()=>read(part,frame(next,original)));
  assert.throws(()=>predictionReceipt(frame(part,original),1900,100100,engine));
  assert.throws(()=>predictionReceipt(frame(part,original),1900,110000,engine,forecasts[part]));
  for(const alter of [
   x=>x.part=next,x=>x.inputs=forecasts[next].inputs,x=>x.worker=engine,x=>x.engine=evidence,
   x=>x.predictions[1].pop(),x=>x.predictions[0][0]='FORGED',x=>x.reports.pop(),
   x=>x.reports[1].pop(),x=>x.reports[0].push([0,'ACCEPTED']),x=>x.profiles.reverse(),
   x=>x.purpose='ve-cross',x=>x.unchanged=false,x=>x.reentryAuthorized=true,
   x=>x.quarantines=0,x=>x.serviceRecoveryVerified=true,x=>x.deploymentEnabled=true,
   x=>x.validationOnly=false,x=>x.rollbackVerified=true,x=>x.status='PASS',x=>x.extra='private'
  ]){
   const altered=structuredClone(original);
   alter(altered);
   assert.throws(()=>read(part,frame(part,altered)));
  }
 }
});

test('only pinned warning positions are allowed and wrong fixture digests cannot reach projection',()=>{
 for(const n of parts){
  const data=sample(n);
  for(const [i,key] of keys(n).entries()){
   const lines=transcript(n,key,i);
   for(const status of ['MONITOR_WARNING','APM_LOG_WARNING']){
    const wrong=structuredClone(data);
    wrong.reports[i][0]=[0,status];
    assert.throws(()=>read(n,frame(n,wrong)));
   }
   for(const suffix of ['0 APM_LOG_WARNING','0 MONITOR_WARNING','256 INCONCLUSIVE','0 MCPD_REJECTED 01020036','1 ACCEPTED']){
    const invalid=lines.slice();
    invalid[0]=selectCases(key)[0].sha256+' '+suffix;
    assert.throws(()=>parseCorpus(invalid.join('\n'),key));
   }
   for(const corrupt of [a=>a.pop(),a=>a.shift(),a=>a.push('UNCHANGED'),a=>a[0]=a[1],
    a=>a[0]=transcript((n+1)%7,keys((n+1)%7)[i],i)[0]]){
    const invalid=lines.slice();
    corrupt(invalid);
    assert.throws(()=>parseCorpus(invalid.join('\n'),key));
   }
  }
 }
});

test('unknown partition numbers cannot select scopes, publish CLI data or run forecasts',async()=>{
 for(const n of [-1,7,0.5,'0',undefined,null])await assert.rejects(fullForecast(n));
 for(const n of ['7','00','-1','0-extra']){
  const list=toolList(n,init);
  assert.notEqual(list.status,0);
  assert.equal(list.stdout,'');
  assert.throws(()=>selectCases('rc88-full-asm-'+n));
 }
 for(const flag of ['--full','--full-0','--full-6','--full-7','--full-00','--full-0-private']){
  const run=spawnSync(process.execPath,['scripts/rc88-predict.mjs',flag,'private'],
   {encoding:'utf8',timeout:10000});
  assert.equal(run.status,1);
  assert.equal(run.stdout,'');
  assert.doesNotMatch(run.stderr,/private|sqlite|\/tmp\//);
 }
});
