// Synthetic transport only. The shared runner never opens a socket, executes
// the fixture script, reads an enrollment or launches a Temporal worker.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {readFileSync} from 'node:fs';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import {hash} from '../lib/live-verify.mjs';
import {compileProposal,inverseLines} from '../lib/verified-plan.mjs';
import {activeVectors,vectors} from './module106-survey.mjs';
import {accessVectors} from './access107.mjs';
import {alternatives,candidates,originals} from './profile107.mjs';
import {qaScope as platformScope} from './qa106.mjs';
import {campaignScope} from './rc94-attended.mjs';
import {combinedProfile,combinedWave,combinedGroups,combinedWorkerTarget,combinedBrowserFixture,requireBrowserBatch,
 combinedWorkerScope,combinedBatchScope,combinedBatches} from './combined107-exercise.mjs';

const address=side=>'192.0.2.'+side;
const args=(side,socket)=>['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+address(side)];
const platforms=['win32','linux','docker'];
const workerWaves=['protection','only-filter','only-bot-strict'];
const browserWaves=['ui-cache','ui-resolver','ui-app','ui-dos','ui-linked','ui-filter','ui-bot'];
const waves=[...workerWaves,...browserWaves];
function trial(side='1',platform='linux',wave='protection'){
 const references=originals.map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,target:hash(address(i+1)),
  boot:hash('boot'+i),running:hash('running'+i),saved:hash('saved'+i),point:hash('point'+i),config:hash('config'+i)}));
 const ref={...references[Number(side)-1],modules:combinedProfile,disposableCopy:true,
  running:hash('running'),boot:hash('boot'),config:hash('config'),point:hash('point')};
 const path=platform==='win32'?'/mnt/c/Test Folder':'/tmp/qa';
 const spec={wave,side,platform,folder:path+'/operator',storage:path+'/private',
  node:platform==='win32'?path+'/operator/node.exe':'/usr/bin/node',
  child:path+(browserWaves.includes(wave)?'/ui106-child.mjs':'/qa106-child.mjs')};
 const step='combined-qa-'+platform;
 const grant={scope:'workflow94',code:hash('test'),deploymentEnabled:false,disposableCopies:false,
  references,moduleTrial:ref,moduleWorker:spec,wizardFixture:combinedWorkerScope(side,step,ref,spec)};
 return {step,ref,spec,grant};
}
const records=wave=>combinedGroups[wave].map((text,index)=>({group:wave,index,digest:hash(text),samples:Array(4).fill('A'.repeat(16)),
 history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],
 ...(browserWaves.includes(wave)?{delivery:['RETAINED','RESTORED'],signOut:true}:{replayRejected:true})}));

test('the three existing worker waves still cover only two reversible survey shapes without duplicate controls',()=>{
 assert.equal(combinedProfile,candidates.access);
 assert.notEqual(combinedProfile,candidates.combined);
 assert.deepEqual(Object.keys(combinedGroups),waves);
 const commands=waves.slice(0,1).flatMap(w=>combinedGroups[w]);
 const positive=activeVectors().filter(([id])=>!id.endsWith('-collision'));
 assert.deepEqual(positive.map(([id])=>id),['filter','bot-strict']);
 assert.deepEqual(commands,positive.map(row=>row[1][0]));
 assert.equal(new Set(commands).size,2);
 for(const [id,[command],[undo]] of positive){
  const rows=compileProposal(command);
  assert.equal(rows.length,1);
  assert.ok(rows[0].extension&&rows[0].create);
  assert.deepEqual(inverseLines(rows,undo),[undo]);
  assert.deepEqual(combinedGroups['only-'+id],[command]);
 }
 assert.notEqual(combinedProfile,alternatives.noswg);
 assert.throws(()=>compileProposal(combinedGroups.protection.join('\n')));
 for(const wave of ['carrier','fraud','only-pem','only-lsn','only-napt',null,[],['carrier'],'__proto__','global','only-fraud','filter-collision','reports','mixed'])
  assert.equal(combinedWave(wave),false);
});

test('each browser wave binds exactly one observed batch and its separately verified inverse',()=>{
 const registry=[...vectors(),...activeVectors(),...accessVectors()];
 for(const wave of browserWaves){
  const name=wave.slice(3);
  assert.equal(combinedBrowserFixture(wave),name);
  const key=({bot:'bot-strict',linked:'access-pair'})[name]??name;
  const [,forward,reverse]=registry.find(([id])=>id===key);
  const change=forward.join('\n');
  const undo=name==='app'?'delete sys application service /Common/qa_app.app/qa_app':reverse.join('\n');
  assert.deepEqual(combinedGroups[wave],[change]);
  const rows=compileProposal(change);
  assert.deepEqual(rows.map(row=>row.command),forward);
  assert.deepEqual(inverseLines(rows,undo),undo.split('\n'));
  assert.equal(requireBrowserBatch(wave,change,undo),true);
  assert.throws(()=>requireBrowserBatch(wave,change+' ',undo));
  assert.throws(()=>requireBrowserBatch(wave,change,undo+'\n'));
  assert.throws(()=>requireBrowserBatch('browser',change,undo));
  assert.throws(()=>requireBrowserBatch(wave==='ui-app'?'ui-cache':'ui-app',change,undo));
  if(name==='app')assert.throws(()=>requireBrowserBatch(wave,change,'delete sys application service /Common/qa_app'));
  if(name==='linked'){
   assert.equal(forward.length,2);
   assert.throws(()=>requireBrowserBatch(wave,forward.toReversed().join('\n'),undo));
   assert.throws(()=>requireBrowserBatch(wave,change,reverse.toReversed().join('\n')));
  }
 }
 for(const wave of [...workerWaves,'ui-node','ui-app\n','ui-bot-strict','ui-fraud','ui-',null,['ui-app']])
  assert.equal(combinedBrowserFixture(wave),undefined);
});

test('browser observations require both ledger states and sign-out, independently of non-UI replay refusal',()=>{
 for(const wave of browserWaves){
  assert.equal(combinedBatches(wave,records(wave)),true);
  for(const mutate of [r=>delete r.signOut,r=>r.signOut=false,r=>r.replayRejected=true,r=>delete r.delivery,
   r=>r.delivery.pop(),r=>r.delivery.reverse(),r=>r.delivery.push('RESTORED'),r=>r.history.pop(),
   r=>r.samples.pop(),r=>r.samples[1]='B'.repeat(16),r=>r.group='browser',r=>r.digest=hash('other')]){
   const batch=records(wave);
   mutate(batch[0]);
   assert.throws(()=>combinedBatches(wave,batch));
  }
  assert.throws(()=>combinedBatches(wave,[...records(wave),...records(wave)]));
 }
});

test('only the private Python input pipe carries the token, with the selected fixture for new waves',async()=>{
 const subject=new URL('ui106-browser.mjs?synthetic',import.meta.url).href;
 const token=hash('synthetic disposable token');
 const frames=[];
 let exit=0;
 function spawn(executable,args,options){
  assert.equal(JSON.stringify([executable,args,options]).includes(token),false);
  assert.deepEqual(options.stdio,['pipe','ignore','pipe']);
  const child=new EventEmitter();
  child.stderr=new PassThrough();
  child.stdin=new Writable({write(data,_,done){
   frames.push(JSON.parse(data));
   if(exit)child.stderr.write('Browser trial stopped at logout\n'+token);
   done();
   setImmediate(()=>child.emit('close',exit,null));
  }});
  return child;
 }
 const synthetic={spawn,execFileSync:()=>'/synthetic',existsSync:()=>true};
 globalThis.ui107Mock=synthetic;
 const hook=registerHooks({
  resolve(name,ctx,next){
   if(ctx.parentURL===subject&&['node:child_process','node:fs'].includes(name))
    return {shortCircuit:true,url:'data:text/javascript,export const {spawn,execFileSync,existsSync}=globalThis.ui107Mock'};
   return next(name,ctx);
  },
  load(url,ctx,next){
   if(url!==subject)return next(url,ctx);
   return {format:'module',shortCircuit:true,
    source:'const process={platform:"linux",env:{}};\n'+readFileSync(new URL(subject),'utf8')};
  }
 });
 const {launchBrowser}=await import(subject).finally(()=>{hook.deregister();delete globalThis.ui107Mock});
 await launchBrowser(19601,token);
 await launchBrowser(19602,token,'node');
 assert.deepEqual(frames,[{port:19601,token},{port:19602,token}]);
 for(const wave of browserWaves){
  const fixture=combinedBrowserFixture(wave);
  await launchBrowser(19606,token,fixture);
  assert.deepEqual(frames.at(-1),{port:19606,token,fixture});
 }
 for(const args of [[19600,token],[19607,token],[19601,token,'other'],[19601,token,'bot','extra'],
  [19601,token,['bot']],[19601,token,'ui-linked'],[19601,token+'x','app']])
  await assert.rejects(launchBrowser(...args),{message:'BROWSER_INPUT'});
 assert.equal(frames.length,9);
 exit=1;
 await assert.rejects(launchBrowser(19606,token,'linked'),{message:'BROWSER_LOGOUT'});
});

test('every platform, wave, slot, storage and original/copy identity remains bound to the new grant',()=>{
 const scopes=new Set();
 for(const side of ['1','2'])for(const platform of platforms)for(const wave of waves){
  const {step,ref,spec,grant}=trial(side,platform,wave);
  const qa=hash(JSON.stringify([platform,wave,[combinedGroups[wave]]]));
  assert.equal(combinedBatchScope(platform,wave),qa);
  assert.equal(platformScope(platform,wave),qa);
  assert.equal(campaignScope(platform,wave),null);
  assert.equal(grant.wizardFixture,hash(JSON.stringify(['107/module-copy',side,step,ref,candidates.access,
   hash(JSON.stringify([qa,spec]))])));
  assert.equal(combinedWorkerTarget(grant,side,step),ref);
  scopes.add(grant.wizardFixture);
  const verify=patch=>combinedWorkerTarget({...grant,...patch},side,step);
  for(const patch of [{platformTrial:{}},{code:null},{deploymentEnabled:true},{disposableCopies:true},
   {scope:'other'},{cleanup:true},{wizardFixture:qa},{moduleWorker:{...spec,storage:'/elsewhere'}}])
   assert.throws(()=>verify(patch));
  for(const patch of [{wave:'global'},{wave:['carrier']},{side:+side},{folder:'/tmp/../other'},
   {storage:'/a\nb'},{node:'./node'},{child:'/tmp/other.mjs'},{extra:true}])
   assert.throws(()=>combinedWorkerScope(side,step,ref,{...spec,...patch}));
  const child=spec.child.replace(/(?:qa|ui)106-child\.mjs$/,browserWaves.includes(wave)?'qa106-child.mjs':'ui106-child.mjs');
  assert.throws(()=>combinedWorkerScope(side,step,ref,{...spec,child}));
  for(const patch of [{disposableCopy:false},{modules:candidates.combined},{boot:grant.references[1].boot},
   {config:grant.references[0].config},{point:grant.references[1].point},{target:hash('other')},{privateKey:'invalid'}]){
   const copy={...ref,...patch};
   assert.throws(()=>verify({moduleTrial:copy,wizardFixture:combinedWorkerScope(side,step,copy,spec)}));
  }
  assert.throws(()=>combinedWorkerTarget(grant,side,'module-qa-'+platform));
 }
 assert.equal(scopes.size,60);
});

let state;
function reset(options={}){
 state={commands:[],writes:[],runs:0,confirms:0,...options};
}
function spawn(file,argv,options){
 assert.equal(file,'/usr/bin/ssh');
 assert.equal(options.timeout,880000);
 const command=argv.at(-1);
 state.commands.push(command);
 const child=new EventEmitter();
 child.stdout=new PassThrough();
 child.stdin=new Writable({
  write(data,_,done){state.writes.push(data.toString());done()},
  final(done){
   child.stdout.end(state.restored??'RESTORED\n');
   setImmediate(()=>child.emit('close',state.exit??0));
   done();
  }
 });
 child.stdout.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+hash(state.image??'running')+' '+hash('ltm')+' '+hash('net')+'\nSTARTED\n');
 return child;
}
async function exercise106(spec,guest,client,confirm,ref){
 assert.equal(ref.modules,combinedProfile);
 assert.deepEqual(guest,args(spec.side,'/guest'));
 assert.deepEqual(client,args(20,'/client'));
 state.runs++;
 await confirm();
 const batches=records(spec.wave);
 state.mutate?.(batches);
 return batches;
}
const wrapper=new URL('combined107-exercise.mjs?synthetic',import.meta.url).href;
const runner=new URL('module106-exercise.mjs?synthetic-107',import.meta.url).href;
const qaScope=(platform,wave)=>state.wrongScope?hash('other'):combinedBatchScope(platform,wave);
async function isolated(fn){
 globalThis.syntheticCombined={spawn,exercise106,qaScope};
 const hook=registerHooks({resolve(specifier,ctx,next){
  if(ctx.parentURL===wrapper&&specifier==='./module106-exercise.mjs')return {shortCircuit:true,url:runner};
  if(ctx.parentURL===runner&&['node:child_process','./qa106.mjs'].includes(specifier))
   return {shortCircuit:true,url:'data:text/javascript,export const {spawn,exercise106,qaScope}=globalThis.syntheticCombined'};
  return next(specifier,ctx);
 }});
 try{
  const {combinedExercise}=await import(wrapper);
  const {moduleExercise}=await import(runner);
  const call=({spec,ref},run=combinedExercise)=>run(args(spec.side,'/guest'),args(20,'/client'),
   async()=>++state.confirms!==state.deny,ref,()=>{},spec);
  await fn(call,moduleExercise);
 }finally{hook.deregister();delete globalThis.syntheticCombined}
}

test('the shared runner requires the exact copy, independent histories and a complete close on all platforms',()=>isolated(async(call,old)=>{
 for(const side of ['1','2'])for(const platform of platforms)for(const wave of waves){
  reset();
  const request=trial(side,platform,wave);
  const result=await call(request);
  assert.deepEqual(result,{version:'17.5.1.6',build:'0.0.25',modules:combinedProfile,platform,wave,
   batches:records(wave),cleanup:true,productionApproved:false,status:'OBSERVED'});
  assert.equal(state.runs,1);
  assert.equal(state.commands.length,1);
  assert.ok(state.commands[0].includes('modules='+combinedProfile+'\n'));
  assert.ok(state.commands[0].includes('grep -Fxq '+combinedProfile+'\n'));
  assert.ok(state.commands[0].includes('trap cleanup EXIT'));
  assert.deepEqual(state.writes,['CLOSE\n']);
  await assert.rejects(call(request,old));
  assert.equal(state.commands.length,1);
 }
}));

test('no replay, partial history, changed scope, skipped health check or ambiguous recovery becomes an observation',()=>isolated(async call=>{
 for(const options of [{wrongScope:true},{deny:1},{deny:2},{deny:3},{deny:4},{image:'drift'},
  {restored:'FAILED\n'},{restored:'RESTORED\nextra\n'},{exit:97}]){
  reset(options);
  await assert.rejects(call(trial()));
  if(options.wrongScope||options.deny===1)assert.equal(state.commands.length,0);
  if(options.deny||options.image||options.wrongScope)assert.deepEqual(state.writes,[]);
 }
 for(const mutate of [b=>b.pop(),b=>b.reverse(),b=>b[0].digest=hash('wrong'),b=>b[1].history.splice(3,0,'COVERED','RETAINED'),
  b=>b[0].samples[1]='?'.repeat(16),b=>b[0].samples.pop(),b=>b[0].replayRejected=false,b=>b[1].history.pop()]){
  reset({mutate});
  await assert.rejects(call(trial()));
  assert.equal(state.runs,1);
  assert.deepEqual(state.writes,[]);
 }
 assert.throws(()=>combinedBatches('protection',records('only-filter')));
}));
