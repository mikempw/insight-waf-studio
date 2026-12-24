// Standalone local drill. Requires Git history and a populated offline npm cache.
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {execFileSync,spawn} from 'node:child_process';
import {once} from 'node:events';
import {cpSync,mkdirSync,mkdtempSync,readFileSync,renameSync,rmSync,writeFileSync} from 'node:fs';
import {createServer,request} from 'node:http';
import {tmpdir} from 'node:os';
import {resolve} from 'node:path';
import {receipt} from '../customer-git.mjs';
import {defaults} from '../public/policy.mjs';

assert.equal(process.platform,'linux');
assert.match(process.version,/^v24\./);
process.umask(0o077);
const root=mkdtempSync(tmpdir()+'/studio-upgrade-');
const origin='https://studio.invalid',data=root+'/data',old=root+'/old';
const secrets={Ops:randomBytes(32).toString('hex'),Alice:randomBytes(32).toString('hex'),Audit:randomBytes(32).toString('hex')};
const configure=role=>{
 writeFileSync(root+'/next',JSON.stringify({origin,mode:'named',accounts:{
  Ops:{role:'admin',tokenFile:root+'/Ops'},Alice:{role,tokenFile:root+'/Alice'},Audit:{role:'auditor',tokenFile:root+'/Audit'}}}));
 renameSync(root+'/next',root+'/accounts');
};
const anchor=head=>writeFileSync(root+'/anchor',JSON.stringify(head));
async function launch(cwd,volume,test){
 const probe=createServer().listen(0,'127.0.0.1');
 await once(probe,'listening');
 const port=String(probe.address().port);
 await new Promise(done=>probe.close(done));
 const child=spawn(process.execPath,['server.mjs'],{cwd,env:{BIND:'127.0.0.1',PORT:port,
  STUDIO_DATA:volume,STUDIO_AUTH_FILE:root+'/accounts',AUDIT_KEY_FILE:root+'/key',
  ...(cwd==='.'?{AUDIT_ANCHOR_FILE:root+'/anchor'}:{})},stdio:['ignore','pipe','pipe']});
 let err='';
 child.stderr.on('data',s=>err+=s);
 const exit=once(child,'close');
 const timer=setTimeout(()=>child.kill('SIGKILL'),20000);
 try{
  const started=await Promise.race([once(child.stdout,'data').then(()=>true),exit.then(()=>false)]);
  if(!test){
   assert.equal(started,false,'stale volume started');
   assert.equal((await exit)[0],1);
   assert.match(err,/Audit history does not contain the trusted anchor/);
   return;
  }
  assert.equal(started,true,'service unavailable');
  const call=async(op,auth,status=200,body={})=>{
   const res=await new Promise((done,fail)=>{
    const req=request({hostname:'127.0.0.1',port,path:'/api/'+op,method:'POST',
     headers:{origin,host:'studio.invalid','content-type':'application/json',...auth},
     signal:AbortSignal.timeout(4000)},done);
    req.on('error',fail);req.end(JSON.stringify(body));
   });
   assert.equal(res.statusCode,status,op+' HTTP '+res.statusCode);
   let text='';res.setEncoding('utf8');
   for await(const chunk of res)text+=chunk;
   const value=JSON.parse(text);
   if(op==='session'&&status===200){
    const cookie=res.headers['set-cookie'][0];
    assert.match(cookie,/; Secure; HttpOnly;/);
    return {'x-studio-session':value.session,cookie:cookie.split(';')[0]};
   }
   return value;
  };
  await test(call,(name,status)=>call('session',{authorization:'Bearer '+secrets[name]},status));
 }finally{
  child.kill();await exit;clearTimeout(timer);
 }
}
function gitReview(hash){
 const cwd=root+'/review',url='https://example.invalid/lab/config';
 mkdirSync(cwd);
 const git=(...args)=>execFileSync('git',args,{cwd,encoding:'utf8'}).trim();
 git('init','-q','-b','main');
 git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');
 git('config','commit.gpgsign','false');
 git('commit','--allow-empty','-qm','initial');
 git('remote','add','origin',url);
 git('update-ref','refs/remotes/origin/main','HEAD');
 const raw=JSON.stringify({schema:'studio/change-plan-v2',rollbackRequired:true,policyHash:hash,
  repository:{provider:'Other Git',url,branch:'main',directory:'plans',approval:'Two reviewers',authentication:'CI identity'}});
 const base=receipt('inspect',raw,cwd).base;
 const {id,head}=receipt('commit',raw,cwd,base);
 const verify=()=>receipt('verify',raw,cwd,base,id);
 assert.equal(verify().rollbackReference,base);
 return ()=>{
  const moved=git('commit-tree',id+'^{tree}','-p',base,'-m','changed receipt');
  git('update-ref','refs/heads/'+head,moved,id);
  assert.throws(verify,/Review branch changed/);
  git('update-ref','refs/heads/'+head,id,moved);
  assert.equal(verify().deploymentEnabled,false);
  git('update-ref','refs/remotes/origin/main',id,base);
  assert.throws(verify,/Base changed/);
 };
}
try{
 for(const [name,value] of Object.entries(secrets))writeFileSync(root+'/'+name,value);
 writeFileSync(root+'/key',randomBytes(32).toString('hex'));
 configure('admin');
 const prior=root+'/prior';
 mkdirSync(prior);
 const revision=process.argv[2]==='--rc87'?'ccadc1f191a3f3959ad2dcd24a0f0c54ffc9cbaa':process.argv[2]==='--rc86'?'57adfd311eb8842b6aff9f8f901abec5faa8fe59':process.argv[2]==='--rc85'?'7ec83ab8da6726bb8e703ca5726325cfe58140ca':process.argv[2]==='--rc84'?'2ce6ea97c323b1f134f14fc30ea2a3f0f8259760':process.argv[2]==='--rc83'?'e9641d31a3b2c15772c092b7c7dca821cdb7ec24':process.argv[2]==='--rc82'?'e9c612cb6b0e38834d3e2bce95718a77e3dfb795':process.argv[2]==='--rc81'?'d0d6d1597c82ae5137386f560769122efb817b40':process.argv[2]==='--rc80'?'233c5400774d8f6a82b7a7eb6992d240fa120635':process.argv[2]==='--rc79'?'777050c9f41741c7b903cfb3330a8aab7b55c4e7':process.argv[2]==='--rc78'?'624d2cc86987e182709af7e8dbaad729da23d5fb':process.argv[2]==='--rc73'?'8c1e74490cefe939b22d4483d9ed06fa10baeb35':'fecab84f6b218803c49f0fad524e566230fa2206';
 execFileSync('git',['archive','-o',root+'/prior.tar',revision]);
 execFileSync('tar',['xf',root+'/prior.tar','-C',prior]);
 execFileSync('npm',['ci','--offline','--ignore-scripts','--no-fund','--no-audit'],{cwd:prior});
 const from=JSON.parse(readFileSync(prior+'/package.json')).version;
 let hash,original,first,current,revoked;
 await launch(prior,data,async(call,login)=>{
  original=await login('Alice');
  hash=(await call('save',original,200,{draft:{...defaults(),name:'upgrade-identity'}})).hash;
  first=(await call('audit/report',original)).head;
 });
 cpSync(data,old,{recursive:true});
 const checkReview=gitReview(hash);
 anchor(first);
 await launch('.',data,async(call,login)=>{
  await call('state',original,401);
  revoked=await login('Alice');
  const auditor=await login('Audit');
  const state=await call('state',revoked);
  assert.equal(state.versions[0].hash,hash);
  assert.match(state.writeHold,/Device writes disabled/);
  await call('audit/report',revoked);
  configure('analyst');
  await call('audit/report',revoked,401);
  await login('Alice',401);
  configure('admin');
  await call('state',revoked,401);
  configure('analyst');
  const report=await call('audit/report',auditor);
  assert(report.head.sequence>first.sequence);
  assert(report.items.some(e=>e.op==='save'&&e.policy===hash));
  assert(report.items.some(e=>e.op==='audit/report'&&e.status==='denied'));
  current=report.head;
 });
 anchor(current);
 const priorAudit=readFileSync(old+'/audit.sqlite');
 await launch('.',old,null);
 assert.deepEqual(readFileSync(old+'/audit.sqlite'),priorAudit);
 await launch('.',data,async(call,login)=>{
  await call('state',revoked,401);
  const analyst=await login('Alice');
  await call('audit/report',analyst,403);
  assert.equal((await call('state',analyst)).versions[0].hash,hash);
  const report=await call('audit/report',await login('Audit'));
  assert(report.items.some(e=>e.seq>current.sequence&&e.actor==='Alice'&&e.op==='audit/report'&&e.status==='denied'));
  for(const secret of Object.values(secrets))assert(!JSON.stringify(report).includes(secret));
 });
 checkReview();
 console.log('PASS',process.version,from,'to',JSON.parse(readFileSync('package.json')).version,
  'revocation, anchored restart, stale restore rejection, receipt and base drift');
}finally{rmSync(root,{recursive:true,force:true})}
