import {test} from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import http from 'node:http';
import {randomBytes} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {createApprovalInbox} from '../lib/approval-inbox.mjs';
import {openJournal} from '../lib/execution-journal.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

const author={user:'maker',role:'operator'},reviewer={user:'checker',role:'admin'};
const plan={author:'maker',target:'sandbox',requestId:'rc50',ha:'Standalone',version:'17.5.1.6',
 build:'0.0.25',operation:'ltm.pool.modify',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((name,i)=>[name,String(i+1).repeat(64)]))};
const scope=readinessScope(plan);
function proof(at){
 return {...plan,scope,strict:true,rollback:true,unresolved:0,unchanged:true,
  risk:'READY_FOR_REVIEW',state:'verified',native:'NATIVE_PASS',agreement:'BOTH_PASS',rehearsed:true,
  validationOnly:true,deploymentApproved:false,reviewRequired:false,fullBaseline:plan.baseline,
  at,expires:at+300000};
}
function setup(t){
 let at=1000;
 const clock=()=>at,journal=openJournal(':memory:',{clock});
 t.after(()=>journal.close());
 return {box:createApprovalInbox({journal,clock}),journal,set:n=>at=n};
}
test('inbox binds a specific verified plan, independent reviewer and one claim',t=>{
 const {box,journal}=setup(t);
 const receipt=proof(1000);
 for(const key of ['at','expires','scope','fullBaseline','reviewRequired','unchanged','inverse','strict','validationOnly','rehearsed']){
  assert.throws(()=>box.submit(author,plan,{...receipt,[key]:undefined}));
 }
 assert.throws(()=>box.submit(reviewer,plan,receipt));
 assert.equal(box.submit(author,plan,receipt),scope);
 receipt.at=0;
 assert.equal(box.inbox({...author,user:'peer'}).items.length,0);
 assert.equal(box.inbox(reviewer).items[0].canReview,true);
 assert.throws(()=>box.take(author,scope));
 for(const who of [author,{user:'MAKER',role:'admin'},{user:'other',role:'analyst'}]){
  assert.throws(()=>box.approve(who,{scope}));
 }
 assert.throws(()=>box.approve(reviewer,{scope,receipt}));
 assert.equal(box.approve(reviewer,{scope}).deploymentEnabled,false);
 assert.equal(journal.approval(scope).purpose,'rehearsal');
 assert.throws(()=>box.approve(reviewer,{scope}));
 assert.throws(()=>box.take(reviewer,scope));
 const job=box.take(author,scope);
 assert.ok(Object.isFrozen(job.plan)&&Object.isFrozen(job.receipt));
 assert.equal(job.receipt.at,1000);
 assert.throws(()=>box.take(author,scope));
 assert.equal(job.journal.begin(job.plan),scope);
});
test('expired and rejected requests cannot become approvals',t=>{
 for(const reject of [true,false]){
  const {box,set,journal}=setup(t);
  box.submit(author,plan,proof(1000));
  if(reject)box.reject(reviewer,{scope});
  else set(301000);
  assert.throws(()=>box.approve(reviewer,{scope}));
  assert.throws(()=>box.take(author,scope));
  assert.equal(journal.approval(scope),null);
 }
});
test('authenticated enterprise API accepts only decisions on internal requests',{skip:process.platform==='win32'},async t=>{
 const dir=mkdtempSync(tmpdir()+'/inbox-');
 const origin='https://studio.test',accounts={},keys={};
 for(const who of [author,reviewer,{user:'reader',role:'analyst'}]){
  const tokenFile=dir+'/'+who.user;
  keys[who.user]=randomBytes(32).toString('hex');
  writeFileSync(tokenFile,keys[who.user],{mode:0o600});
  accounts[who.user]={tokenFile,role:who.role};
 }
 writeFileSync(dir+'/audit',randomBytes(32).toString('hex'));
 writeFileSync(dir+'/auth',JSON.stringify({mode:'named',origin,accounts}));
 const sock=http.createServer();
 sock.listen(0,'127.0.0.1');await once(sock,'listening');
 const port=sock.address().port;
 await new Promise(ok=>sock.close(ok));
 const source="import {submitRehearsal,takeRehearsal} from './server.mjs';"+
  "process.on('message',({owner,plan,receipt})=>process.send(plan?submitRehearsal(owner,plan,receipt):takeRehearsal(owner,receipt.scope).receipt.scope));";
 const child=spawn(process.execPath,['--input-type=module','-e',source],{
  env:{PORT:String(port),AUDIT_KEY_FILE:dir+'/audit',STUDIO_AUTH_FILE:dir+'/auth',STUDIO_DATA:dir,BIND:'127.0.0.1'},
  stdio:['ignore','pipe','inherit','ipc']});
 t.after(async()=>{
  if(child.exitCode===null){child.kill();await once(child,'exit')}
  rmSync(dir,{recursive:true,force:true});
 });
 await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>{throw Error('Startup failed')})]);
 function post(op,headers,body={}){
  return new Promise((resolve,reject)=>{
   const req=http.request({hostname:'127.0.0.1',port,method:'POST',path:'/api/'+op,
    headers:{Host:'studio.test',Origin:origin,'Content-Type':'application/json',...headers}},res=>{
     let s='';res.on('data',chunk=>s+=chunk);res.on('end',()=>{
      resolve({code:res.statusCode,data:JSON.parse(s),cookie:res.headers['set-cookie']?.[0].split(';')[0]});
     });
   });
   req.on('error',reject);req.end(JSON.stringify(body));
  });
 }
 async function session(user){
  const {cookie,data}=await post('session',{Authorization:'Bearer '+keys[user]});
  return {Cookie:cookie,'X-Studio-Session':data.session};
 }
 const a=await session('maker'),b=await session('checker'),c=await session('reader');
 const owner=a['X-Studio-Session'],receipt=proof(Date.now());
 assert.equal((await post('rehearsal/submit',b,{plan,receipt})).code,403);
 assert.equal((await post('rehearsal/inbox',c)).code,403);
 assert.equal((await post('rehearsal/inbox',{'X-Studio-Session':owner})).code,401);
 child.send({owner,plan,receipt});
 assert.equal((await once(child,'message'))[0],scope);
 assert.deepEqual((await post('rehearsal/inbox',b)).data.items[0].plan,plan);
 assert.equal((await post('rehearsal/approve',a,{scope})).code,403);
 assert.equal((await post('rehearsal/approve',b,{scope,receipt})).code,400);
 assert.equal((await post('rehearsal/approve',b,{scope})).data.decision,'APPROVED');
 assert.equal((await post('rehearsal/approve',b,{scope})).code,400);
 assert.equal((await post('rehearsal/take',b,{scope})).code,403);
 child.send({owner,receipt});
 assert.equal((await once(child,'message'))[0],scope);
 const audit=await post('audit/report',b);
 assert.equal(audit.code,200);
 assert.ok(JSON.stringify(audit.data).includes(scope));
 assert.ok(!JSON.stringify(audit.data).includes(plan.baseline));
});

test('review rejects ambiguous plans, evidence and scope before evaluating hidden or active fields',t=>{
 const {box}=setup(t);
 let accessed=0;
 for(const kind of ['plan','receipt','scope']){
  const value=kind==='plan'?plan:kind==='receipt'?proof(900):{scope};
  const name=kind==='scope'?'scope':'author';
  for(const object of [
   Object.defineProperty({...value},'shadow',{value:1}),
   Object.defineProperty({...value},name,{enumerable:true,get(){accessed++;return value[name]}}),
   new Proxy({...value},{ownKeys(){accessed++;return Object.keys(value)}}),
   Object.assign(Object.create({hidden:1}),value)
  ]){
   if(kind==='scope')assert.throws(()=>box.approve(reviewer,object));
   else assert.throws(()=>box.submit(author,kind==='plan'?object:plan,kind==='receipt'?object:proof(900)));
  }
  if(kind==='receipt')box.submit(author,plan,proof(900));
 }
 assert.equal(accessed,0);
 box.approve(reviewer,{scope});
});
