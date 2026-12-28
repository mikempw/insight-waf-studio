// Synthetic transport only. The shared runner never opens a socket, executes
// the fixture script, reads an enrollment or launches a Temporal worker.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import {hash} from '../lib/live-verify.mjs';
import {compileProposal,inverseLines} from '../lib/verified-plan.mjs';
import {combinedVectors} from './module106-survey.mjs';
import {alternatives,candidates,originals} from './profile107.mjs';
import {qaScope as platformScope} from './qa106.mjs';
import {campaignScope} from './rc94-attended.mjs';
import {combinedProfile,combinedWave,combinedGroups,combinedWorkerTarget,
 combinedWorkerScope,combinedBatchScope,combinedBatches} from './combined107-exercise.mjs';

const address=side=>'192.0.2.'+side;
const args=(side,socket)=>['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+address(side)];
const platforms=['win32','linux','docker'];
const waves=['protection','carrier','fraud','only-filter','only-bot-strict','only-lsn','only-napt','only-pem'];
function trial(side='1',platform='linux',wave='carrier'){
 const references=originals.map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,target:hash(address(i+1)),
  boot:hash('boot'+i),running:hash('running'+i),saved:hash('saved'+i),point:hash('point'+i),config:hash('config'+i)}));
 const ref={...references[Number(side)-1],modules:combinedProfile,disposableCopy:true,
  running:hash('running'),boot:hash('boot'),config:hash('config'),point:hash('point')};
 const path=platform==='win32'?'/mnt/c/Test Folder':'/tmp/qa';
 const spec={wave,side,platform,folder:path+'/operator',storage:path+'/private',
  node:platform==='win32'?path+'/operator/node.exe':'/usr/bin/node',child:path+'/qa106-child.mjs'};
 const step='combined-qa-'+platform;
 const grant={scope:'workflow94',code:hash('test'),deploymentEnabled:false,disposableCopies:false,
  references,moduleTrial:ref,moduleWorker:spec,wizardFixture:combinedWorkerScope(side,step,ref,spec)};
 return {step,ref,spec,grant};
}
const records=wave=>combinedGroups[wave].map((text,index)=>({group:wave,index,digest:hash(text),samples:Array(4).fill('A'.repeat(16)),
 history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],replayRejected:true}));

test('only six reversible survey shapes are eligible, always as single proposals with no duplicate controls',()=>{
 assert.equal(combinedProfile,alternatives.noswg);
 assert.notEqual(combinedProfile,candidates.combined);
 assert.deepEqual(Object.keys(combinedGroups),waves);
 const commands=waves.slice(0,3).flatMap(w=>combinedGroups[w]);
 const positive=combinedVectors().filter(([id])=>!id.endsWith('-collision'));
 assert.deepEqual(positive.map(([id])=>id),['filter','bot-strict','lsn','napt','pem','fraud']);
 assert.deepEqual(commands,positive.map(row=>row[1][0]));
 assert.equal(new Set(commands).size,6);
 for(const [id,[command],[undo]] of positive){
  const rows=compileProposal(command);
  assert.equal(rows.length,1);
  assert.ok(rows[0].extension&&rows[0].create);
  assert.deepEqual(inverseLines(rows,undo),[undo]);
  assert.deepEqual(combinedGroups[id==='fraud'?id:'only-'+id],[command]);
 }
 assert.equal(positive[2][2][0],positive[3][2][0]);
 assert.throws(()=>compileProposal(combinedGroups.carrier.join('\n')));
 for(const wave of [null,[],['carrier'],'__proto__','global','only-fraud','filter-collision','reports','mixed'])
  assert.equal(combinedWave(wave),false);
});

test('every platform, wave, slot, storage and original/copy identity remains bound to the new grant',()=>{
 const scopes=new Set();
 for(const side of ['1','2'])for(const platform of platforms)for(const wave of waves){
  const {step,ref,spec,grant}=trial(side,platform,wave);
  const qa=hash(JSON.stringify([platform,wave,[combinedGroups[wave]]]));
  assert.equal(combinedBatchScope(platform,wave),qa);
  assert.equal(platformScope(platform,wave),qa);
  assert.equal(campaignScope(platform,wave),null);
  assert.equal(grant.wizardFixture,hash(JSON.stringify(['107/module-copy',side,step,ref,alternatives.noswg,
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
  for(const patch of [{disposableCopy:false},{modules:candidates.combined},{boot:grant.references[1].boot},
   {config:grant.references[0].config},{point:grant.references[1].point},{target:hash('other')},{privateKey:'invalid'}]){
   const copy={...ref,...patch};
   assert.throws(()=>verify({moduleTrial:copy,wizardFixture:combinedWorkerScope(side,step,copy,spec)}));
  }
  assert.throws(()=>combinedWorkerTarget(grant,side,'module-qa-'+platform));
 }
 assert.equal(scopes.size,48);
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
 assert.throws(()=>combinedBatches('carrier',records('only-lsn')));
}));
