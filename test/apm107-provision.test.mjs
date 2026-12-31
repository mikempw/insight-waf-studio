// Temporary provisioning request controls. All references, receipts and
// supervisor frames here are synthetic. No lab SSH or service operations.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {hash} from '../lib/live-verify.mjs';
import {apmProgram,apmCommands,apmFixture} from './module106-provision.mjs';
import {apmScope,apmTarget} from './module106-grant.mjs';
import {saveProgram,saveScope,saveTarget} from './apm107-save.mjs';
import {asmProgram,asmCommands} from './module106-provision.mjs';
import {requestCopyScope,requestCopyTarget} from './module106-grant.mjs';

const refs=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('target'+i),running:hash('running'+i),boot:hash('boot'+i),
 saved:hash('saved'+i),config:hash('config'+i),point:hash('point'+i)}));
const copy={...refs[0],disposableCopy:true,boot:hash('copy boot'),point:hash('copy point'),config:hash('copy config')};
const active={...copy,modules:'apm,ltm',running:hash('APM startup'),saved:hash('APM saved')};
const binding={inventory:hash('inventory'),journalDigest:hash('journal'),pair:refs.map((r,i)=>[r.target,hash('scope'+i)])};
const change=['modify sys provision asm level none','modify sys provision apm level nominal'];
const undo=['modify sys provision apm level none','modify sys provision asm level nominal'];
const cases=[['apm-provision',copy,change,undo],['apm-restore',active,undo,change]];
const issue=(moduleTrial,wizardFixture)=>({scope:'workflow94',schema:1,binding,code:hash('code'),
 issued:100000,expires:1200000,service:'qa_origin/priority/5-15-5',deploymentEnabled:false,
 disposableCopies:false,references:refs,moduleTrial,wizardFixture});
const batch=commands=>"('"+commands.join("' '")+"')";
function fixtureGrant(step,ref){
 return issue(ref,apmScope('1',step,ref,apmFixture(ref,step)));
}
function saveCase(step,ref,forward,inverse){
 const prior=fixtureGrant(step,ref);
 const raw=Buffer.from(JSON.stringify(prior));
 const modules=step==='apm-provision'?'apm,ltm':'asm,ltm';
 const post={...ref,modules,running:hash('new '+step)};
 const save={...issue(post,saveScope('1',post,hash(raw))),issued:130000,apmIssued:prior.issued,apmRequest:hash(raw)};
 const receipt={at:120000,value:{result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:ref.modules,requested:modules,
  forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),validatedAndDiscarded:3,
  provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false}};
 return {raw,save,post,receipt};
}

for(const [step,ref,forward,inverse] of cases){
 test(step+' uses exactly the prior two-command copy transaction, with the other direction as rollback',()=>{
  const guest=apmProgram(ref,step),fixture=apmFixture(ref,step),grant=fixtureGrant(step,ref);
  assert.deepEqual(apmCommands('1',step),{forward,inverse});
  assert.equal(hash(guest),fixture);
  assert.ok(guest.includes('forward='+batch(forward)+'\ninverse='+batch(inverse)));
  const mirror=step==='apm-provision'?'asm-restore':'asm-provision';
  assert.deepEqual(asmCommands('2',mirror),{forward,inverse});
  assert.equal(guest,asmProgram({...ref,name:'F5BIGIP2'},mirror));
  assert.match(guest,/commit_copy\(\) \(\n  \(\( \$# == 2 \)\)/);
  assert.equal(guest.match(/^discard "/gm).length,3);
  assert.match(guest,/baseline && echo VALIDATED >&4/);
  assert.match(guest,/\[\[ "\$action" = SUBMIT \]\] && baseline/);
  assert.doesNotMatch(guest,/load sys config|save sys config|reboot/);
  assert.equal(apmTarget(grant,'1',step,fixture),ref);
  for(const patch of [{asmRequest:hash('cross-scope')},{asmIssued:100000}])assert.throws(()=>apmTarget({...grant,...patch},'1',step,fixture));
  assert.throws(()=>apmTarget(grant,'2',step,fixture));
  assert.throws(()=>apmTarget(grant,'1',step,hash('other')));
  assert.throws(()=>apmCommands('2',step));
  assert.throws(()=>apmProgram(ref,step,change));
  for(const other of ['routing-provision','asm-provision','asm-restore','request-lifecycle',step==='apm-provision'?'apm-restore':'apm-provision'])
   assert.throws(()=>apmTarget(grant,'1',other,fixture));
  for(const patch of [{moduleWorker:null},{cleanup:false},{platformTrial:null},{deploymentEnabled:true},
    {apmIssued:100000},{disposableCopies:true},{references:refs.toReversed()}])
   assert.throws(()=>apmTarget({...grant,...patch},'1',step,fixture));
  for(const patch of [{name:'F5BIGIP2'},{modules:'apm,asm,ltm'},{disposableCopy:false},{target:'x'},{forward:change}])
   assert.throws(()=>apmProgram({...ref,...patch},step));
  for(const patch of [{target:refs[1].target},{boot:refs[0].boot},{point:refs[1].point},{config:refs[0].config},
    step==='apm-provision'?{saved:hash('drift')}:{running:refs[0].running}]){
   const bad={...ref,...patch};
   assert.throws(()=>apmTarget(fixtureGrant(step,bad),'1',step,apmFixture(bad,step)));
  }
 });
 test(step+' save requires a separate current permit and identical closed request on the same disk',()=>{
  const {raw,save,post,receipt}=saveCase(step,ref,forward,inverse);
  const validate=(g=save,prior=raw,closed=raw,result=receipt)=>saveTarget(g,'1',prior,closed,result);
  assert.equal(validate(),post);
  assert.throws(()=>saveTarget(save,'2',raw,raw,receipt));
  assert.throws(()=>saveScope('2',post,hash(raw)));
  assert.throws(()=>saveProgram({...post,name:'F5BIGIP2'}));
  assert.equal(saveProgram(post).match(/tmsh -q save sys config/g).length,1);
  assert.doesNotMatch(saveProgram(post),/reboot|modify sys provision/);
  assert.throws(()=>validate(save,raw,Buffer.from('unclosed')));
  for(const patch of [{apmRequest:hash('wrong')},{apmIssued:100001},{issued:receipt.at},
    {code:hash('other')},{deploymentEnabled:true},{moduleWorker:{}},{platformTrial:{}},{cleanup:true}])
   assert.throws(()=>validate({...save,...patch}));
  for(const patch of [{running:ref.running},{boot:hash('restarted')},{saved:hash('changed')},
    {point:hash('replaced')},{config:hash('other')},{target:refs[1].target},{modules:ref.modules}]){
   const other={...post,...patch};
   assert.throws(()=>validate({...save,moduleTrial:other,wizardFixture:saveScope('1',other,hash(raw))}));
  }
  for(const patch of [{result:'OBSERVED'},{rollbackVerified:true},{validatedAndDiscarded:2},{forward:hash('wrong')},
    {inverse:receipt.value.forward},{requested:'gtm,ltm'},{provisioningVerified:true}])
   assert.throws(()=>validate(save,raw,raw,{...receipt,value:{...receipt.value,...patch}}));
 });
}

test('row 20 checks a fresh copy grant after either transition and cannot borrow the provisioning permit',()=>{
 const {modules}=active;
 const fixture=hash('per-request only'),step='request-lifecycle';
 const grant=(side,ref)=>issue(ref,requestCopyScope(side,step,ref,fixture));
 assert.equal(requestCopyTarget(grant('1',active),'1',step,fixture),active);
 assert.throws(()=>requestCopyTarget(fixtureGrant('apm-restore',active),'1',step,fixture));
 assert.throws(()=>requestCopyScope('1',step,copy,fixture));
 // B can return through its existing asm-restore operation only if a fresh
 // read confirms APM/LTM and the exact original saved-file digest.
 const b={...refs[1],disposableCopy:true,boot:hash('B copy'),point:hash('B disk'),config:hash('B state')};
 const bAsm={...b,modules:'asm,ltm',running:hash('B changed')};
 assert.deepEqual(asmCommands('2','asm-restore'),{forward:change,inverse:undo});
 assert.throws(()=>requestCopyScope('2',step,bAsm,fixture));
 assert.equal(requestCopyTarget(grant('2',b),'2',step,fixture),b);
 const drift={...b,saved:hash('different saved files')};
 assert.throws(()=>requestCopyTarget(grant('2',drift),'2',step,fixture));
 assert.equal(modules,b.modules);
});

// Test workflow94 dispatch with fake links, fake journal and scripted
// observations only. No real supervisor sockets or guest processes.
test('workflow94 fences both directions and separate save on copy 1 before journaling results',async()=>{
 const subject=new URL('rc94-attended.mjs?apm-provision-test',import.meta.url).href;
 const s={hash,apmFixture,saveProgram,files:[]};
 const mocks={
  'node:fs':'export const readFileSync=x=>{s.files.push(x.pathname);return x.pathname},lstatSync=()=>{},writeFileSync=()=>{throw Error()}',
  'node:os':'export const userInfo=()=>({homedir:"/fixture"})',
  'node:child_process':'export const spawnSync=(...args)=>s.spawn(...args)',
  '../lib/rc91-studio-policy.mjs':'export const trialGrant=()=>structuredClone(s.grant)',
  '../lib/rc88-saved-config.mjs':'export const sha=s.hash,verifyDirectory=()=>{},syncDir=()=>{},writePrivate=(f,b)=>s.log.push([f,JSON.parse(b).value])',
  '../scripts/rc94-audit.mjs':'export const sandboxClosure=()=>({activeSandboxHolds:0})',
  '../lib/rc94-admission.mjs':'export const poolImplementation=()=>"test"',
  './rc94-live.mjs':'export const recoveryCode=()=>"test"',
  './rc94-isolated.mjs':'export const connect=(_a,_b,_c,i)=>i,isolatedModule=(...args)=>s.guard(...args),isolated=()=>{throw Error()},isolatedCopy=isolated,observe=isolated',
  './module106-provision.mjs':'export const apmFixture=s.apmFixture,provisionApm=(...args)=>s.provision(...args)',
  './apm107-save.mjs':'export const saveProgram=s.saveProgram,priorApmRequest=(...args)=>s.previous(...args)',
 };
 globalThis.apmProvision107=s;
 const hooks=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(mocks,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent('const s=globalThis.apmProvision107;'+mocks[name])};
  return next(name,ctx);
 }});
 try{
  const {exercise,trialCode}=await import(subject);
  const code=trialCode();
  for(const file of ['module106-grant.mjs','module106-provision.mjs','routing107-save.mjs','apm107-save.mjs'])
   assert.ok(s.files.some(path=>path.endsWith('/'+file)),file);
  s.guard=async(link,index,ref,phase,work)=>{
   assert.deepEqual([link,index,ref,phase],[0,0,s.ref,'provision']);
   const result=await work(['fixture'],'client',async()=>{if(s.fault==='lost')s.grant.code=hash('revoked')});
   assert.ok(s.log.every(([name])=>!name.endsWith('-result.json')));
   if(s.fault==='release')throw Error('release');
   return result;
  };
  s.provision=async(guest,permit,ref,step)=>{
   assert.deepEqual([guest,ref,step],[['fixture'],s.ref,s.step]);
   assert.equal(await permit(),true);
   return {result:'REQUESTED',deploymentEnabled:false,provisioningVerified:false,rollbackVerified:false,productionApproved:false};
  };
  s.previous=(grant,side)=>{
   assert.equal(side,'1');
   assert.equal(grant.apmIssued,100000);
   return s.ref;
  };
  s.spawn=(path,args)=>{
   assert.equal(path,'/usr/bin/ssh');
   assert.equal(args[0],'fixture');
   assert.match(args[1],/tmsh -q save sys config/);
   return {status:0,stdout:s.fault==='lost-save'?'':'SAVED\n'};
  };
  const save=saveCase(...cases[0]).save;
  for(const [step,grant] of [
   ...cases.map(([step,ref])=>[step,fixtureGrant(step,ref)]),
   ['apm-save',save],['apm-save',saveCase(...cases[1]).save]
  ]){
   const run=(fault,side='1')=>{
    s.grant=structuredClone({...grant,expires:Date.now()+(fault==='expired'?100:1300000),code});
    s.log=[];s.fault=fault;s.ref=grant.moduleTrial;s.step=step;
    return exercise('workflow94',null,null,null,step,side);
   };
   const result=await run();
   assert.equal(result.status,'REQUESTED');
   assert.match(s.log.at(-1)[0],/-result\.json$/);
   assert.equal(result.provisioningVerified,false);
   for(const fault of ['expired','lost','release',...(step==='apm-save'?['lost-save']:[])]){
    await assert.rejects(run(fault));
    assert.ok(s.log.every(([name])=>!name.endsWith('-result.json')));
   }
   await assert.rejects(run(null,'2'));
   assert.equal(s.log.length,0);
  }
 }finally{hooks.deregister();delete globalThis.apmProvision107}
});
