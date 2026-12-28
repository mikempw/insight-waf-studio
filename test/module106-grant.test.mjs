import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerHooks} from 'node:module';
import {moduleScope,moduleTarget,qualifiedProfile,moduleWorkerScope,moduleWorkerTarget} from './module106-grant.mjs';
import {qaScope} from './qa106.mjs';

for(const side of ['1','2'])for(const step of ['module-provision','module-survey']){
 test('module copy '+side+' binds the '+step+' intent to one isolated disk and immutable origin',()=>{
  const fixtures='f'.repeat(64);
  const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
   name:'F5BIGIP'+(i+1),modules,target:String(i).repeat(64),boot:'1'.repeat(64),point:'2'.repeat(64),
   config:'3'.repeat(64),running:'4'.repeat(64),saved:'5'.repeat(64)
  }));
  const original=references[+side-1];
  const ref={...original,boot:'6'.repeat(64),config:'7'.repeat(64),point:'8'.repeat(64),
   modules:step==='module-provision'?original.modules:qualifiedProfile,disposableCopy:true};
  const scope=moduleScope(side,step,ref,fixtures);
  const grant={scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,moduleTrial:ref,wizardFixture:scope};
  const verify=(item=grant)=>moduleTarget(item,side,step,fixtures);
  assert.deepEqual(verify(),ref);
  for(const patch of [{deploymentEnabled:true},{disposableCopies:true},{cleanup:{}},{platformTrial:{}},
    {scope:'wafcopy94'},{wizardFixture:'wrong'},{moduleTrial:original}])
   assert.throws(()=>verify({...grant,...patch}),/MODULE_SCOPE/);
  assert.throws(()=>moduleTarget(grant,side,'other',fixtures));
  assert.throws(()=>moduleTarget(grant,side==='1'?'2':'1',step,fixtures));
  assert.throws(()=>moduleTarget(grant,side,step,'0'.repeat(64)));
  for(const patch of [{disposableCopy:false},{config:original.config},{boot:original.boot},{point:original.point},
    {modules:'ltm'},{target:'9'.repeat(64)},{name:'other'},{fields:{}},...(step==='module-provision'?[{saved:'b'.repeat(64)}]:[])]){
   const changed={...ref,...patch};
   assert.throws(()=>verify({...grant,moduleTrial:changed,wizardFixture:moduleScope(side,step,changed,fixtures)}));
  }
 });
}

const sha=x=>createHash('sha256').update(x).digest('hex');
function qaGrant(platform='linux',wave='global',side='1'){
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:sha('target'+i),boot:sha('boot'+i),point:sha('point'+i),
  config:sha('config'+i),running:sha('running'+i),saved:sha('saved'+i)
 }));
 const ref={...references[+side-1],boot:sha('boot'),config:sha('config'),point:sha('point'),
  modules:qualifiedProfile,disposableCopy:true};
 const top=platform==='win32'?'/mnt/c/Test Folder':'/tmp/qa';
 const spec={platform,wave,side,folder:top+'/operator',storage:top+'/private',
  node:platform==='win32'?top+'/operator/node.exe':'/usr/bin/node',child:top+'/qa106-child.mjs'};
 const step='module-qa-'+platform;
 const fixture=moduleWorkerScope(side,step,ref,spec);
 return {scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,moduleTrial:ref,
  code:sha('code'),moduleWorker:spec,wizardFixture:fixture,expires:Date.now()+1200000};
}

test('all 18 module grants require the exact copy, platform, side, fixture batch and complete worker specification',()=>{
 for(const platform of ['win32','linux','docker'])for(const wave of ['global','firewall','reports'])for(const side of ['1','2']){
  const grant=qaGrant(platform,wave,side),ref=grant.moduleTrial,spec=grant.moduleWorker;
  const step='module-qa-'+platform,scope=qaScope(platform,wave);
  assert.match(scope,/^[a-f0-9]{64}$/);
  assert.equal(grant.wizardFixture,moduleScope(side,step,ref,sha(JSON.stringify([scope,spec]))));
  const verify=g=>moduleWorkerTarget(g,side,step);
  assert.deepEqual(verify(grant),ref);
  assert.throws(()=>moduleWorkerTarget(grant,side==='1'?'2':'1',step));
  for(const key of ['storage','node','child','folder','platform','side','wave']){
   const changed={...spec,[key]:spec[key]+'-changed'};
   assert.throws(()=>verify({...grant,moduleWorker:changed}));
  }
  for(const patch of [{moduleTrial:grant.references[0]},{moduleTrial:undefined},{moduleWorker:undefined},
    {platformTrial:spec},{cleanup:{}},{scope:'ha94'},{disposableCopies:true},{deploymentEnabled:true},
    {wizardFixture:scope},{code:undefined},{wizardFixture:moduleScope(side,step,ref,scope)}]){
   assert.throws(()=>verify({...grant,...patch}));
  }
  for(const patch of [{step:'other'},{wave:'settings'},{wave:['firewall']},{side:+side},{storage:'../test'},
    {child:spec.folder+'/../qa106-child.mjs'},{node:'node'},{folder:'/a\nb'},{storage:'s'},{platform:'mac'}]){
   assert.throws(()=>moduleWorkerScope(side,step,ref,{...spec,...patch}));
  }
  for(const patch of [{modules:'asm,ltm'},{disposableCopy:false},{boot:grant.references[1].boot},
    {target:grant.references[side==='1'?1:0].target}]){
   const changed={...ref,...patch};
   assert.throws(()=>verify({...grant,moduleTrial:changed,wizardFixture:moduleWorkerScope(side,step,changed,spec)}));
  }
  for(const invalid of ['module-survey','module-provision','qa106-'+platform,'module-qa-ios']){
   assert.throws(()=>moduleWorkerTarget(grant,side,invalid));
   assert.throws(()=>moduleTarget(grant,side,invalid,scope));
  }
 }
});

// Exercise the actual dispatch branch. Never open a journal, spawn a
// worker or contact the management network in these tests.
test('the attended module path requires an intact grant through guard release and journals each stage',async()=>{
 const subject=new URL('rc94-attended.mjs?module-worker-test',import.meta.url).href;
 const key='moduleWorker106Test';
 const state={sha,codeFiles:[]};
 const fake={
  'node:fs':'export const readFileSync=x=>{s.codeFiles.push(x.pathname);return x.pathname},lstatSync=()=>{},writeFileSync=()=>{throw Error()}',
  'node:os':'export const userInfo=()=>({homedir:"/test"})',
  '../lib/rc91-studio-policy.mjs':'export const trialGrant=()=>structuredClone(s.grant)',
  '../lib/rc88-saved-config.mjs':'export const sha=s.sha,verifyDirectory=()=>{},syncDir=()=>{},writePrivate=(f,b)=>s.log.push([f,JSON.parse(b).value])',
  '../scripts/rc94-audit.mjs':'export const sandboxClosure=()=>({activeSandboxHolds:0})',
  '../lib/rc94-admission.mjs':'export const poolImplementation=()=>"test"',
  './rc94-live.mjs':'export const recoveryCode=()=>"test"',
  './rc94-isolated.mjs':'export const connect=(_a,_b,_c,i)=>i,isolatedModule=(...args)=>s.guard(...args),isolated=()=>{throw Error()},isolatedCopy=isolated,observe=isolated',
  './module106-exercise.mjs':'export const moduleExercise=(...args)=>s.exercise(...args)'
 };
 globalThis[key]=state;
 const hooks=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(fake,name)){
   const src='const s=globalThis.'+key+';'+fake[name];
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(src)};
  }
  return next(name,ctx);
 }});
 try{
  const {exercise,campaignScope,trialCode}=await import(subject);
  const code=trialCode();
  for(const file of ['module106-grant.mjs','module106-exercise.mjs','qa106.mjs','rc94-isolated.mjs',
    ...['gtm','afm','profiles'].flatMap(m=>[m+'-inventory106.sh',m+'-model106.mjs'])]){
   assert.ok(state.codeFiles.some(url=>url.endsWith('/'+file)),file);
  }
  for(const wave of ['global','firewall','reports']){
   assert.equal(campaignScope('linux',wave),null);
   assert.equal(campaignScope('linux',[wave]),null);
  }
  assert.equal(campaignScope('linux','settings'),qaScope('linux','settings'));
  let change,confirmations,launched;
  state.guard=async(link,index,ref,phase,work)=>{
   assert.equal(link,index);
   assert.equal(phase,'guard');
   assert.equal(index,+state.grant.moduleWorker.side-1);
   assert.deepEqual(ref,state.grant.moduleTrial);
   return work('guest','client',async()=>{
    confirmations++;
    if(change==='lost')state.grant.code=sha('changed');
   });
  };
  state.exercise=async(guest,client,confirm,ref,stage,spec)=>{
   assert.deepEqual([guest,client,ref,spec],['guest','client',state.grant.moduleTrial,state.grant.moduleWorker]);
   launched++;
   assert.equal(await confirm(),true);
   stage('setup');stage('closing');
   const {platform,wave}=spec;
   const batches=Array.from({length:wave==='reports'?2:3},(_,index)=>{
    const history=['REVIEWED','DISPATCHING','RETAINED'];
    if(wave!=='reports'&&index<2)history.push('COVERED','RETAINED');
    history.push('RESTORING','RESTORED');
    return {group:wave,index,digest:sha('task'+index),history,samples:Array(4).fill('A'.repeat(16)),replayRejected:true};
   });
   if(change==='history')batches[0].history.pop();
   if(change==='probe')batches[0].samples[0]='?'.repeat(16);
   if(change==='consumed')batches[0].replayRejected=false;
   if(change==='late')state.grant.wizardFixture=sha('expired');
   return {status:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:ref.modules,
    platform,wave,batches,cleanup:change!=='dirty',productionApproved:false};
  };
  function run(grant,step,side='1',fault){
   state.grant=structuredClone(grant);state.log=[];
   change=fault;confirmations=launched=0;
   return exercise('workflow94',null,null,null,step,side);
  }
  for(const [platform,wave,side] of [['win32','global','2'],['linux','firewall','1'],['docker','reports','2']]){
   const g={...qaGrant(platform,wave,side),code},step='module-qa-'+platform;
   const result=await run(g,step,side);
   assert.equal(result.result,'OBSERVED');
   assert.equal(launched,1);
   assert.equal(confirmations,2);
   const prefix='/test/.local/state/insight-studio/trial-'+sha(JSON.stringify(g))+'-'+step+side+'-';
   assert.deepEqual(state.log.map(([file])=>file),['intent','stage-1','stage-2','result'].map(x=>prefix+x+'.json'));
   assert.deepEqual(state.log[0][1],{step,side,fixture:g.wizardFixture,wave});
   assert.deepEqual(state.log.slice(1,3).map(([,v])=>v),['setup','closing']);
  }
  const grant={...qaGrant(),code},step='module-qa-linux';
  for(const [patch,s] of [[{code:sha('old')},step],[{expires:Date.now()+10000},step],
   [{platformTrial:grant.moduleWorker},step],[{},'module-qa-docker'],[{},'qa106-linux'],[{},'clean'],
   [{moduleWorker:undefined},'module-survey'],[{moduleTrial:undefined},step]]){
   await assert.rejects(run({...grant,...patch},s));
   assert.equal(launched,0);
   assert.deepEqual(state.log,[]);
  }
  const {moduleWorker,moduleTrial,...ordinary}=grant;
  for(const s of ['qa106-linux','clean','temporal-linux']){
   await assert.rejects(run({...ordinary,platformTrial:moduleWorker,wizardFixture:qaScope('linux','global')},s));
   assert.deepEqual(state.log,[]);
  }
  for(const fault of ['lost','late','history','probe','consumed','dirty']){
   await assert.rejects(run(grant,step,'1',fault));
   assert.equal(launched,fault==='lost'?0:1);
   assert.equal(state.log.some(([path])=>path.endsWith('-result.json')),false);
  }
 }finally{hooks.deregister();delete globalThis[key]}
});
