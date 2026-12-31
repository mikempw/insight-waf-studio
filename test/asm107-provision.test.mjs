// Temporary provisioning request controls. All references, receipts and
// supervisor frames here are synthetic. No lab SSH or service operations.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {hash} from '../lib/live-verify.mjs';
import {asmProgram,asmCommands,asmFixture} from './module106-provision.mjs';
import {asmScope,asmTarget} from './module106-grant.mjs';
import {saveProgram,saveScope,saveTarget} from './asm107-save.mjs';
import {provisionProgram as previousCopy} from './attended-waf-copy.mjs';
import {wafGraphFixture,wafGraphScope,wafGraphTarget,wafGraphProgram,wafBindFixture,wafBindProgram,wafBindScope,wafBindTarget} from './waf107-bind.mjs';

const refs=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('target'+i),running:hash('running'+i),boot:hash('boot'+i),
 saved:hash('saved'+i),config:hash('config'+i),point:hash('point'+i)}));
const copy={...refs[1],disposableCopy:true,boot:hash('copy boot'),point:hash('copy point'),config:hash('copy config')};
const active={...copy,modules:'asm,ltm',running:hash('ASM startup'),saved:hash('ASM saved')};
const binding={inventory:hash('inventory'),journalDigest:hash('journal'),pair:refs.map((r,i)=>[r.target,hash('scope'+i)])};
const change=['modify sys provision apm level none','modify sys provision asm level nominal'];
const undo=['modify sys provision asm level none','modify sys provision apm level nominal'];
const cases=[['asm-provision',copy,change,undo],['asm-restore',active,undo,change]];
const issue=(moduleTrial,wizardFixture)=>({scope:'workflow94',schema:1,binding,code:hash('code'),
 issued:100000,expires:1200000,service:'qa_origin/priority/5-15-5',deploymentEnabled:false,
 disposableCopies:false,references:refs,moduleTrial,wizardFixture});
const batch=commands=>"('"+commands.join("' '")+"')";
function fixtureGrant(step,ref){
 return issue(ref,asmScope('2',step,ref,asmFixture(ref,step)));
}
function saveCase(step,ref,forward,inverse){
 const prior=fixtureGrant(step,ref);
 const raw=Buffer.from(JSON.stringify(prior));
 const modules=step==='asm-provision'?'asm,ltm':'apm,ltm';
 const post={...ref,modules,running:hash('new '+step)};
 const save={...issue(post,saveScope('2',post,hash(raw))),issued:130000,asmIssued:prior.issued,asmRequest:hash(raw)};
 const receipt={at:120000,value:{result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:ref.modules,requested:modules,
  forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),validatedAndDiscarded:3,
  provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false}};
 return {raw,save,post,receipt};
}

for(const [step,ref,forward,inverse] of cases){
 test(step+' uses exactly the prior two-command copy transaction, with the other direction as rollback',()=>{
  const guest=asmProgram(ref,step),fixture=asmFixture(ref,step),grant=fixtureGrant(step,ref);
  assert.deepEqual(asmCommands('2',step),{forward,inverse});
  assert.equal(hash(guest),fixture);
  assert.ok(guest.includes('forward='+batch(forward)+'\ninverse='+batch(inverse)));
  assert.ok(previousCopy(copy).includes('forward='+batch(change)+'\ninverse='+batch(undo)));
  assert.match(guest,/commit_copy\(\) \(\n  \(\( \$# == 2 \)\)/);
  assert.equal(guest.match(/^discard "/gm).length,3);
  assert.match(guest,/baseline && echo VALIDATED >&4/);
  assert.match(guest,/\[\[ "\$action" = SUBMIT \]\] && baseline/);
  assert.doesNotMatch(guest,/load sys config|save sys config|reboot/);
  assert.equal(asmTarget(grant,'2',step,fixture),ref);
  assert.throws(()=>asmTarget(grant,'1',step,fixture));
  assert.throws(()=>asmTarget(grant,'2',step,hash('other')));
  assert.throws(()=>asmCommands('1',step));
  assert.throws(()=>asmProgram(ref,step,change));
  for(const other of ['routing-provision','waf-split','waf-policy',step==='asm-provision'?'asm-restore':'asm-provision'])
   assert.throws(()=>asmTarget(grant,'2',other,fixture));
  for(const patch of [{moduleWorker:null},{cleanup:false},{platformTrial:null},{deploymentEnabled:true},
    {asmIssued:100000},{disposableCopies:true},{references:refs.toReversed()}])
   assert.throws(()=>asmTarget({...grant,...patch},'2',step,fixture));
  for(const patch of [{name:'F5BIGIP1'},{modules:'apm,asm,ltm'},{disposableCopy:false},{target:'x'},{forward:change}])
   assert.throws(()=>asmProgram({...ref,...patch},step));
  for(const patch of [{target:refs[0].target},{boot:refs[1].boot},{point:refs[0].point},{config:refs[1].config},
    step==='asm-provision'?{saved:hash('drift')}:{running:refs[1].running}]){
   const bad={...ref,...patch};
   assert.throws(()=>asmTarget(fixtureGrant(step,bad),'2',step,asmFixture(bad,step)));
  }
 });
 test(step+' save requires a separate current permit and identical closed request on the same disk',()=>{
  const {raw,save,post,receipt}=saveCase(step,ref,forward,inverse);
  const validate=(g=save,prior=raw,closed=raw,result=receipt)=>saveTarget(g,'2',prior,closed,result);
  assert.equal(validate(),post);
  assert.throws(()=>saveTarget(save,'1',raw,raw,receipt));
  assert.throws(()=>saveScope('1',post,hash(raw)));
  assert.throws(()=>saveProgram({...post,name:'F5BIGIP1'}));
  assert.equal(saveProgram(post).match(/tmsh -q save sys config/g).length,1);
  assert.doesNotMatch(saveProgram(post),/reboot|modify sys provision/);
  assert.throws(()=>validate(save,raw,Buffer.from('unclosed')));
  for(const patch of [{asmRequest:hash('wrong')},{asmIssued:100001},{issued:receipt.at},
    {code:hash('other')},{deploymentEnabled:true},{moduleWorker:{}},{platformTrial:{}},{cleanup:true}])
   assert.throws(()=>validate({...save,...patch}));
  for(const patch of [{running:ref.running},{boot:hash('restarted')},{saved:hash('changed')},
    {point:hash('replaced')},{config:hash('other')},{target:refs[0].target},{modules:ref.modules}]){
   const other={...post,...patch};
   assert.throws(()=>validate({...save,moduleTrial:other,wizardFixture:saveScope('2',other,hash(raw))}));
  }
  for(const patch of [{result:'OBSERVED'},{rollbackVerified:true},{validatedAndDiscarded:2},{forward:hash('wrong')},
    {inverse:receipt.value.forward},{requested:'gtm,ltm'},{provisioningVerified:true}])
   assert.throws(()=>validate(save,raw,raw,{...receipt,value:{...receipt.value,...patch}}));
 });
}

test('split WAF keeps slot 1 fixture, guest and grant bytes and binds the new ASM-on-slot-2 grant separately',()=>{
 const original={...refs[0],disposableCopy:true,boot:hash('copy-boot'),point:hash('copy-point'),config:hash('copy-config')};
 const step='waf-split';
 assert.equal(wafBindFixture(),'8a3a56d238c03cc00c60edf04ecb2ac1eeb5b6e825b5c8eca0348a25ced3c262');
 assert.equal(wafBindScope('1',step,original),'41f482d26ea28ac66eb3390379640a5bc67a805dc2bc585eefff1ec647b384bc');
 assert.equal(hash(wafBindProgram(original)),'2cf4c43396bd5378e0a7a34f9aa6852e4da83a684d9562e918ca0bbba84b072d');
 const grant=issue(active,wafBindScope('2',step,active));
 assert.equal(wafBindTarget(grant,'2',step),active);
 assert.throws(()=>wafBindTarget(grant,'1',step));
 assert.throws(()=>wafBindTarget(grant,'2','waf-policy'));
 const sameBytes={...active,boot:original.boot,saved:original.saved,running:original.running};
 assert.equal(wafBindProgram(sameBytes),wafBindProgram(original));
 for(const patch of [{name:'F5BIGIP1'},{disposableCopy:false},{modules:'apm,ltm'},{modules:'apm,asm,ltm'}])
  assert.throws(()=>wafBindScope('2',step,{...active,...patch}));
 for(const patch of [{target:refs[0].target},{point:refs[1].point},{config:refs[0].config},
   {running:refs[1].running},{boot:refs[1].boot}]){
  const ref={...active,...patch};
  assert.throws(()=>wafBindTarget(issue(ref,wafBindScope('2',step,ref)),'2',step));
 }
});

// Test workflow94 dispatch with fake links, fake journal and scripted
// observations only. No real supervisor sockets or guest processes.
test('workflow94 fences both directions, separate save, and split control on copy 2 before journaling results',async()=>{
 const subject=new URL('rc94-attended.mjs?asm-provision-test',import.meta.url).href;
 const s={hash,asmFixture,wafGraphFixture,wafGraphTarget,saveProgram,files:[]};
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
  './module106-provision.mjs':'export const asmFixture=s.asmFixture,provisionAsm=(...args)=>s.provision(...args)',
  './asm107-save.mjs':'export const saveProgram=s.saveProgram,priorAsmRequest=(...args)=>s.previous(...args)',
  './waf107-bind.mjs':'export const wafGraphFixture=s.wafGraphFixture,wafGraphTarget=s.wafGraphTarget,wafBindTrial=(...args)=>s.split(...args)'
 };
 globalThis.asmProvision107=s;
 const hooks=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(mocks,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent('const s=globalThis.asmProvision107;'+mocks[name])};
  return next(name,ctx);
 }});
 try{
  const {exercise,trialCode}=await import(subject);
  const code=trialCode();
  for(const file of ['module106-grant.mjs','module106-provision.mjs','routing107-save.mjs','asm107-save.mjs','waf107-bind.mjs'])
   assert.ok(s.files.some(path=>path.endsWith('/'+file)),file);
  const actions=['BEGIN','CREATE','ATTACH','DETACH','REMOVE','RESTORED no'];
  s.guard=async(link,index,ref,phase,work)=>{
   assert.deepEqual([link,index,ref,phase],[1,1,s.ref,s.step==='waf-split'?'guard':'provision']);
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
  s.split=async(guest,permit,ref)=>{
   assert.deepEqual([guest,ref],[['fixture'],active]);
   for(const action of actions)assert.equal(await permit(action),true);
   return {scope:wafGraphFixture(),fixedGraphRollbackVerified:true,selectedFieldsVerified:true,status:'RESTORED',enforcementModes:Array(3).fill('transparent'),reconciled:false,
    postStateInverses:['CLEAN','CLEAN'],policyUnchanged:true,cleanup:true,disposableCopy:true,productionApproved:false,
    deploymentEnabled:false,strictService:'REVIEW',offlineRollbackVerified:false,trafficVerified:false};
  };
  s.previous=(grant,side)=>{
   assert.equal(side,'2');
   assert.equal(grant.asmIssued,100000);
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
   ['asm-save',save],['waf-split',issue(active,wafGraphScope('2','waf-split',active))]
  ]){
   const run=(fault,side='2')=>{
    s.grant=structuredClone({...grant,expires:Date.now()+(fault==='expired'?100:1300000),code});
    s.log=[];s.fault=fault;s.ref=grant.moduleTrial;s.step=step;
    return exercise('workflow94',null,null,null,step,side);
   };
   const result=await run();
   assert.equal(result.status,step==='waf-split'?'RESTORED':'REQUESTED');
   assert.match(s.log.at(-1)[0],/-result\.json$/);
   if(step==='waf-split')assert.deepEqual(s.log.slice(1,-1).map(([,row])=>row.action),actions);
   else assert.equal(result.provisioningVerified,false);
   for(const fault of ['expired','lost','release']){
    await assert.rejects(run(fault));
    assert.ok(s.log.every(([name])=>!name.endsWith('-result.json')));
   }
   await assert.rejects(run(null,'1'));
   assert.equal(s.log.length,0);
  }
 }finally{hooks.deregister();delete globalThis.asmProvision107}
});
