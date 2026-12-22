// Real named HTTP sessions, server inbox, SQLite journal and coordinator.
// The test adapter alone is synthetic. Only loopback HTTP is contacted.
import {test} from 'node:test';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {randomBytes} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import http from 'node:http';
import assert from 'node:assert/strict';
import {openJournal} from '../lib/execution-journal.mjs';

const fixture=String.raw`
 import {submitRehearsal,takeRehearsal} from './server.mjs';
 import {readinessScope} from './lib/rc47-readiness.mjs';
 import {rehearse} from './lib/rehearsal.mjs';
 import assert from 'node:assert/strict';
 process.on('message',async ({owner,scope,requestId})=>{
  if(!scope){
   const plan={author:'maker',target:'ve',requestId,ha:'Standalone',version:'17.5.1.6',
    build:'0.0.25',operation:'ltm.pool.modify',probeCount:16,
    ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
      .map((key,i)=>[key,String(i+1).repeat(64)]))};
   const at=Date.now();
   const receipt={...plan,scope:readinessScope(plan),at,expires:at+120000,fullBaseline:plan.baseline,
    risk:'READY_FOR_REVIEW',validationOnly:true,deploymentApproved:false,reviewRequired:false,
    state:'verified',native:'NATIVE_PASS',agreement:'BOTH_PASS',rehearsed:true,unchanged:true,
    strict:true,rollback:true,unresolved:0};
   return process.send(submitRehearsal(owner,plan,receipt));
  }
  const job=takeRehearsal(owner,scope);
  const p=job.plan;
  let running=p.baseline;
  const calls=[];
  const session={labOnly:true,scope,async call(name,params){
   const op=name.replace(/^bigip_lab_pool_/,'');
   calls.push(op);
   assert.equal(params.seq,calls.length);
   assert.equal(params.scope,scope);
   const base={scope,target:p.target,adapter:p.adapter,seq:params.seq};
   if(op==='inspect')return {...base,running,profile:running===p.baseline?p.profile:p.postProfile,
    settled:true,active:true,ready:true,ha:p.ha,version:p.version,build:p.build};
   if(op==='probe'){
    const bad=p.requestId==='fault'&&params.phase==='changed';
    return {...base,servicePlan:p.servicePlan,required:16,passed:bad?0:16,failedAttempts:bad?16:0,status:bad?'FAIL':'PASS'};
   }
   assert.ok(op==='apply'||op==='inverse');
   assert.equal(params.expected,running);
   assert.equal(params.change,op==='apply'?p.proposal:p.inverse);
   running=op==='apply'?p.expected:p.baseline;
   return {...base,status:'CONFIRMED'};
  }};
  const result=await rehearse({...job,session});
  assert.equal(running,p.baseline);
  assert.throws(()=>takeRehearsal(owner,scope));
  process.send({result,calls});
 });
`;

test('named reviewer decision drives single-use rehearsal and records failed service recovery',
 {skip:process.platform==='win32',timeout:20000},async t=>{
 const dir=mkdtempSync(tmpdir()+'/review-flow-');
 const accounts={},tokens={},origin='https://studio.test';
 for(const user of ['maker','checker']){
  accounts[user]={role:'admin',tokenFile:dir+'/'+user};
  tokens[user]=randomBytes(32).toString('hex');
  writeFileSync(dir+'/'+user,tokens[user]);
 }
 writeFileSync(dir+'/auth',JSON.stringify({mode:'named',origin,accounts}));
 writeFileSync(dir+'/audit',randomBytes(32).toString('hex'));
 const listener=http.createServer();
 listener.listen(0,'127.0.0.1');await once(listener,'listening');
 const port=listener.address().port;
 await new Promise(ok=>listener.close(ok));
 const child=spawn(process.execPath,['--input-type=module','-e',fixture],{
  env:{PORT:String(port),STUDIO_DATA:dir,STUDIO_AUTH_FILE:dir+'/auth',AUDIT_KEY_FILE:dir+'/audit',BIND:'127.0.0.1'},
  stdio:['ignore','pipe','inherit','ipc']});
 t.after(async()=>{
  if(child.exitCode===null&&child.signalCode===null){child.kill();await once(child,'exit')}
  rmSync(dir,{recursive:true,force:true});
 });
 const failure=once(child,'exit').then(()=>{throw Error('Unexpected enterprise test server exit')});
 await Promise.race([once(child.stdout,'data'),failure]);
 async function internal(fields){
  const wait=once(child,'message');
  child.send(fields);
  return (await Promise.race([wait,failure]))[0];
 }
 function post(path,headers,body={}){
  return new Promise((resolve,reject)=>{
   const req=http.request({hostname:'127.0.0.1',port,path:'/api/'+path,method:'POST',
    headers:{Host:'studio.test',Origin:origin,'Content-Type':'application/json',...headers}},res=>{
    let raw='';res.on('data',chunk=>raw+=chunk);res.on('end',()=>resolve({
     code:res.statusCode,body:JSON.parse(raw),cookie:res.headers['set-cookie']?.[0].split(';')[0]}));
   });
   req.on('error',reject);req.end(JSON.stringify(body));
  });
 }
 async function login(user){
  const r=await post('session',{Authorization:'Bearer '+tokens[user]});
  assert.equal(r.code,200);
  return {Cookie:r.cookie,'X-Studio-Session':r.body.session};
 }
 const maker=await login('maker'),checker=await login('checker'),owner=maker['X-Studio-Session'];
 for(const requestId of ['healthy','fault']){
  const scope=await internal({owner,requestId});
  const page=await post('rehearsal/inbox',checker);
  assert.ok(page.body.items.some(row=>row.scope===scope&&row.canReview));
  assert.equal((await post('rehearsal/approve',maker,{scope})).code,400);
  const decision=await post('rehearsal/approve',checker,{scope});
  assert.equal(decision.body.decision,'APPROVED');
  assert.equal(decision.body.deploymentEnabled,false);
  const {result,calls}=await internal({owner,scope});
  const healthy=requestId==='healthy';
  assert.deepEqual(result,{scope,status:healthy?'REHEARSED':'RECOVERED_FAILURE',deploymentEnabled:false});
  assert.deepEqual(calls,['probe','inspect','apply','inspect','probe','inspect','inverse','inspect','probe','inspect']);
  assert.equal((await post('rehearsal/approve',checker,{scope})).code,400);
  const db=openJournal(dir+'/rehearsals.sqlite');
  try{
   assert.equal(db.approval(scope).reviewer,'checker');
   assert.equal(db.approval(scope).consumed,true);
   assert.deepEqual(db.pending(),[]);
   assert.deepEqual(db.history(scope).map(e=>e.event),['APPROVED','STARTED','APPLYING','APPLIED',
    ...(healthy?['PROBED']:[]),'RESTORING','RESTORED',healthy?'VERIFIED':'RECOVERED_FAILURE']);
  }finally{db.close()}
 }
});
