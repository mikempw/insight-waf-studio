import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough,Transform} from 'node:stream';
import {DatabaseSync} from 'node:sqlite';
import {deploymentJournal} from '../lib/rc88-deployment-journal.mjs';
import {openPoolMcp} from '../lib/rc88-deployment-mcp.mjs';
import {servePoolMcp} from '../lib/pool-mcp-service.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

const plan={requestId:'change-1',target:'fixture',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,profile:'a'.repeat(64),
 baseline:'b'.repeat(64),expected:'c'.repeat(64),proposal:'d'.repeat(64),inverse:'e'.repeat(64),
 postProfile:'f'.repeat(64),servicePlan:'1'.repeat(64),adapter:'2'.repeat(64)};
const scope=readinessScope(plan),epoch='3'.repeat(64);
async function setup(t,mode,alter){
 const db=new DatabaseSync(':memory:');
 const journal=deploymentJournal(db);
 const input=new Transform({transform(buf,encoding,cb){
  const m=JSON.parse(buf);
  if(m.params.arguments?.op==='apply')alter?.(m);
  cb(null,JSON.stringify(m)+'\n');
 }});
 const output=new PassThrough();
 const calls=[];
 let running=plan.baseline,claims=0,valid=true;
 const authority={
  checkOriginal:(target,s,e)=>valid&&s===scope&&target===plan.target&&e===epoch,
  claimDispatch:(s,id,e,nonce)=>++claims===1&&s===scope&&id===plan.requestId&&e===epoch&&nonce.length===64&&mode!=='denied'
 };
 const adapter={async call(name,a){
  const reply={...a,exclusive:true};
  calls.push(a.op);
  if(a.op==='inspect')return {...reply,ready:true,active:true,settled:true,license:mode==='unlicensed'?'UNKNOWN':'VERIFIED',
    ha:plan.ha,version:plan.version,build:plan.build,running,profile:running===plan.baseline?plan.profile:plan.postProfile};
  if(a.op==='probe')return {...reply,status:'PASS',passed:2,failedAttempts:a.phase==='changed'&&mode==='probe'?1:0};
  assert.equal(a.expected,running);
  running=a.op==='apply'?plan.expected:plan.baseline;
  if(mode==='lost'&&a.op==='apply')throw Error('Uncertain');
  if(mode==='fence')valid=false;
  return {...reply,status:'CONFIRMED'};
 }};
 const done=servePoolMcp({input,output,plan,epoch,authority,journal,adapter});
 const s=await openPoolMcp(plan,epoch,{stdin:input,stdout:output});
 t.after(async()=>{s.close();await done;db.close()});
 const arm=async()=>{await s.inspect();await s.probe('baseline');await s.inspect()};
 return {s,arm,calls,state:()=>journal.status(scope),claims:()=>claims};
}
for(const mode of ['ok','lost','probe'])test('private MCP service / '+mode,async t=>{
 const {s,arm,calls,state,claims}=await setup(t,mode);
 await arm();
 assert.equal(claims(),0);
 if(mode==='lost')await assert.rejects(s.apply());
 else await s.apply();
 assert.equal(await s.inspect(),plan.expected);
 if(mode!=='lost'){
  if(mode==='probe')await assert.rejects(s.probe('changed'));
  else await s.probe('changed');
 }
 assert.equal(await s.inspect(),plan.expected);
 if(mode!=='ok'){
  await s.inverse();
  await s.inspect();
  await s.probe('restored');
  assert.equal(await s.inspect(),plan.baseline);
 }
 assert.equal(claims(),1);
 assert.equal(state(),mode==='ok'?'VERIFIED':'RECOVERED');
 assert.deepEqual(calls.filter(x=>['apply','inverse'].includes(x)),mode==='ok'?['apply']:['apply','inverse']);
});
for(const mode of ['unlicensed','denied','fence'])test('private MCP service holds / '+mode,async t=>{
 const {s,arm,calls,state}=await setup(t,mode);
 if(mode==='unlicensed')await assert.rejects(arm());
 else{await arm();await assert.rejects(s.apply())}
 assert.equal(calls.includes('apply'),mode==='fence');
 assert.equal(state(),mode==='fence'?'DISPATCHING':'CANCELLED');
});
for(const field of ['scope','target','requestId','epoch','adapter','seq','session','expected','change','op','extra','method','name']){
 test('private MCP service rejects altered '+field+' before dispatch',async t=>{
  const {s,arm,calls,claims}=await setup(t,'ok',m=>{
   if(field==='method')m.method='other';
   else if(field==='name')m.params.name='other';
   else m.params.arguments[field]='0'.repeat(64);
  });
  await arm();
  await assert.rejects(s.apply());
  assert.equal(claims(),0);
  assert.ok(!calls.includes('apply'));
 });
}
