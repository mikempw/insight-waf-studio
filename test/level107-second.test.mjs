// Entirely synthetic. No real socket, grant, deployment or file writes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {asmTarget,asmScope,levelTarget107} from './module106-grant.mjs';
import {asmCommands,asmFixture} from './module106-provision.mjs';
import {levelProgram107,levelFixture107} from './level107-lifecycle.mjs';
import {secondLevelFixture107,secondLevelProgram107,levelGuards} from './level107-second.mjs';
import {secondLevelScope107,secondLevelTarget107} from './level107-prerequisite.mjs';

const bytes=v=>Buffer.from(JSON.stringify(v));
const change='modify sys provision asm level minimum',restore='modify sys provision asm level nominal';
const step='level-lifecycle',key=step+'2',scope=secondLevelFixture107();
function trialData(code=hash('code'),preparedSave=false){
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
  target:hash('192.0.2.'+(i+1)),running:hash('running'+i),boot:hash('boot'+i),
  saved:hash('saved'+i),config:hash('config'+i),point:hash('point'+i)}));
 const binding={inventory:hash('inventory'),journalDigest:hash('journal'),pair:references.map((r,i)=>[r.target,hash('scope'+i)])};
 const common={scope:'workflow94',schema:1,code,service:'qa_origin/priority/5-15-5',
  deploymentEnabled:false,disposableCopies:false,binding,references};
 const copy={...references[1],running:hash('re-encrypted on copy'),disposableCopy:true,boot:hash('copy boot'),
  point:hash('copy point'),config:hash('copy config')};
 const issued=Date.now()-200000;
 const prior={...common,issued,expires:issued+1200000,moduleTrial:copy,
  wizardFixture:asmScope('2','asm-provision',copy,asmFixture(copy,'asm-provision'))};
 const ref={...copy,modules:'asm,ltm',running:hash('prepared running'),saved:preparedSave?hash('prepared saved'):copy.saved};
 const asmRequest=hash(bytes(prior));
 const grant=structuredClone({...common,issued:prior.issued+150000,expires:prior.issued+1500000,
  asmIssued:prior.issued,asmRequest,moduleTrial:ref,wizardFixture:secondLevelScope107('2',step,ref,scope,asmRequest)});
 const {forward,inverse}=asmCommands('2','asm-provision');
 const proof={closed:bytes(prior),intent:bytes({at:prior.issued+1000,value:{step:'asm-provision',side:'2',fixture:prior.wizardFixture}}),
  result:bytes({at:prior.issued+15000,value:{result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:'apm,ltm',requested:'asm,ltm',
   forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),validatedAndDiscarded:3,
   provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false}})};
 return {proof,grant,ref,prior};
}
const check=s=>secondLevelTarget107(s.grant,'2',step,scope,s.proof);
function edit(s,key,mutate){
 const body=JSON.parse(s.proof[key]);
 mutate(body);
 s.proof[key]=bytes(body);
}
test('the original and its peer are immutable, and one closed ASM request binds the new same-boot copy',()=>{
 for(const saved of [false,true]){
  const s=trialData(undefined,saved);
  assert.deepEqual(check(s),s.ref);
  assert.throws(()=>levelTarget107(s.grant,'2',step,scope));
  assert.throws(()=>asmTarget(s.grant,'2','asm-restore',scope));
  assert.throws(()=>secondLevelTarget107(s.grant,'1',step,scope,s.proof));
  assert.throws(()=>secondLevelTarget107(s.grant,'2',step,levelFixture107(),s.proof));
  assert.throws(()=>secondLevelTarget107(s.grant,'2','asm-provision',scope,s.proof));
 }
 for(const mutate of [
  s=>s.grant.references[0].running=hash('other'),s=>s.grant.references[1].saved=hash('other'),
  s=>s.grant.binding.pair[0][0]=hash('other'),s=>s.grant.code=hash('other'),s=>s.grant.moduleWorker={},
  s=>s.grant.deploymentEnabled=true,s=>s.grant.asmIssued++,s=>s.grant.asmRequest=hash('unrelated'),
  s=>s.grant.moduleTrial.saved=hash('post enrollment drift'),s=>s.grant.moduleTrial.running=hash('post enrollment drift'),
  s=>s.grant.issued=s.prior.issued,s=>{s.grant.issued+=2700000;s.grant.expires+=2700000},
  s=>s.proof.closed=bytes(s.grant),s=>s.proof.intent=Buffer.concat([s.proof.intent,Buffer.from('\n')]),
  s=>edit(s,'intent',v=>v.value.step='asm-restore'),s=>edit(s,'intent',v=>v.value.side='1'),
  s=>edit(s,'intent',v=>v.at=s.prior.issued-1),s=>edit(s,'result',v=>v.value.requested='apm,ltm'),
  s=>edit(s,'result',v=>v.value.provisioningVerified=true),s=>edit(s,'result',v=>v.value.result='OBSERVED'),
  s=>edit(s,'result',v=>v.value.inverse=hash('other')),s=>edit(s,'result',v=>v.at=s.grant.issued+1)
 ]){
  const s=trialData();mutate(s);assert.throws(()=>check(s));
 }
 for(const key of ['boot','config','point','target','running']){
  const s=trialData(),r=s.grant.moduleTrial;
  r[key]=key==='running'?s.prior.moduleTrial.running:hash('substituted '+key);
  s.grant.wizardFixture=secondLevelScope107('2',step,r,scope,s.grant.asmRequest);
  assert.throws(()=>check(s));
 }
});

const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
test('only the two level commands survive the correct slot-two PTY template, with full state and readiness waits',()=>{
 for(const saved of [false,true]){
  const {grant,ref}=trialData(undefined,saved);
  const code=secondLevelProgram107(ref,grant.references[1].saved);
  assert.equal((code.match(/modify sys provision/g)??[]).length,2);
  assert.ok(code.includes("change='"+change+"'")&&code.includes("restore='"+restore+"'"));
  assert.doesNotMatch(code,/load sys config|save sys config|reboot|modify sys provision apm|commit_copy\(/i);
  for(const line of ['bigstart status asm mcpd tmm sod','settled minimum','settled nominal','guard_submission "$@" && send_line',
   'state nominal','clean "$restore" && state minimum','check_lock','sleep 15','level_inventory "$1" "$running"'])
   assert.ok(code.includes(line),line);
  assert.ok(code.includes('saved='+ref.saved)&&code.includes('running='+ref.running));
  assert.equal(code.includes('need(pair(files)==stored==saved)'),!saved);
  assert.throws(()=>levelProgram107(ref));
  assert.throws(()=>secondLevelProgram107(ref));
  assert.throws(()=>secondLevelProgram107({...ref,name:'F5BIGIP1'},grant.references[1].saved));
  assert.throws(()=>secondLevelProgram107(grant.references[1],ref.saved));
  if(existsSync(bash)){
   const r=spawnSync(bash,['--noprofile','--norc','-n'],{input:code,encoding:'utf8',windowsHide:true,timeout:10000});
   assert.equal(r.status,0,r.stderr);
  }
 }
});
import {PassThrough,Writable} from 'node:stream';
import {EventEmitter} from 'node:events';
const target=new URL('level107-second.mjs?synthetic',import.meta.url).href;
let run;
const mock={
 spawn(binary,argv){
  assert.equal(binary,'/usr/bin/ssh');
  assert.match(argv.at(-1),/^exec timeout -k 5 790 \/bin\/bash -c '/);
  run.started=true;
  const child=new EventEmitter();
  const stream=child.stdout=new PassThrough();
  const emit=()=>{
   while(run.queue.length){
    const event=run.queue.shift();
    stream.write(event+'\n');
    if(event.startsWith('READY '))break;
   }
  };
  stream.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+[run.ref.running,hash('ltm'),hash('net')].join(' ')+'\n');
  emit();
  child.stdin=new Writable({write(data,_,cb){
   run.writes.push(data.toString().trim());
   if(run.queue.length)emit();
   cb();
  },final(cb){
   stream.end(run.trailing?'extra\n':'');
   setImmediate(()=>child.emit('close',run.exit??0));
   cb();
  }});
  return child;
 },
 stat(path){return {uid:9,dev:1,ino:path,mode:384,isSocket:()=>true}}
};
const mocks={
 'node:child_process':'export const {spawn}=globalThis.secondLevelLifecycle107Mock',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=globalThis.secondLevelLifecycle107Mock.stat,realpathSync=x=>x'
};
globalThis.secondLevelLifecycle107Mock=mock;
const hooks=registerHooks({
 resolve(name,ctx,next){
  if(ctx.parentURL===target&&Object.hasOwn(mocks,name))return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mocks[name])};
  return next(name,ctx);
 },
 load(url,ctx,next){
  const out=next(url,ctx);
  return url===target?{...out,source:"const process={platform:'linux',getuid:()=>9};const console={error(){}};\n"+out.source}:out;
 }
});
const {secondLevelLifecycle107}=await import('./level107-second.mjs?synthetic').finally(()=>{
 hooks.deregister();delete globalThis.secondLevelLifecycle107Mock;
});
const guest=n=>['-T','-F','/dev/null','-S','/fixture/'+n,'-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+n];
let round=0;
function execute(options={}){
 run={writes:[],guards:[],ref:{...trialData().ref,point:hash('test'+(++round))},
  queue:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','MINIMUM_READY',
   'INVERSE_VALIDATED','READY NOMINAL','REQUESTED_NOMINAL','RESTORED'],...options};
 return secondLevelLifecycle107(guest(2),async action=>{
  run.guards.push(action);
  return action!==run.deny;
 },run.ref,trialData().grant.references[1].saved);
}
test('an acknowledgement is never startup, and a second confirmation is mandatory for inverse dispatch',async()=>{
 const result=await execute();
 assert.equal(result.slot,2);
 assert.deepEqual(run.guards,levelGuards);
 assert.deepEqual(run.writes,['SUBMIT MINIMUM','SUBMIT NOMINAL']);
 assert.equal(result.proposal,hash(change));
 assert.equal(result.inverse,hash(restore));
 for(const key of ['sameBoot','promptActive','runningMatched','savedMatched','rollbackVerified'])assert.equal(result[key],true);
 for(const key of ['restartVerified','trafficVerified','productionApproved','deploymentEnabled'])assert.equal(result[key],false);
 assert.doesNotMatch(JSON.stringify(result),/192\.0\.2|F5BIGIP|\/config\//);
 await assert.rejects(execute({ref:run.ref}));
 assert.ok(!run.started);
 for(const patch of [...levelGuards.map(deny=>({deny})),{trailing:true},{exit:112},
  {queue:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','READY NOMINAL']},
  {queue:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','MINIMUM_READY','INVERSE_VALIDATED','READY NOMINAL','REQUESTED_NOMINAL','REBOOT REQUIRED']}]){
  await assert.rejects(execute(patch));
  if(patch.deny)assert.ok(!run.writes.includes('SUBMIT '+patch.deny));
 }
});

test('slot two reducer requires the parent request, exact closed grant and independent before and after captures',async()=>{
 const source=hash('synthetic release').slice(0,40),code=hash('synthetic adapter');
 const url=new URL('report107-receipt.mjs?synthetic-second-level',import.meta.url).href;
 const hook=registerHooks({load(id,ctx,next){
  const loaded=next(id,ctx);
  if(id!==url)return loaded;
  // Synthetic pin isolated to this one test module only.
  const pin=JSON.stringify([source,code,scope]);
  const src=loaded.source.toString().replace(/(\x27level-lifecycle\x27:\[\s*\[[^\]]+\],\s*(?:\/\/[^\n]*\n\s*)?)\[[^\]]+\]/,
   (_,prefix)=>prefix+pin);
  assert.ok(src.includes(pin));
  return {...loaded,source:src};
 }});
 const {verifyLevelLifecycleReceipt}=await import(url).finally(()=>hook.deregister());
 const s=trialData(code);
 const result=await execute({ref:s.ref});
 const proof={source,closure:bytes(s.grant),before:{...s.ref},after:{...s.ref},asm:s.proof};
 const started=s.grant.issued+500,guards=[1000,2000,60000,120000].map(n=>started+n);
 const files={
  [key+'-intent']:bytes({at:started,value:{side:'2',step,fixture:s.grant.wizardFixture}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{action:levelGuards[i],fixture:scope}})])),
  [key+'-result']:bytes({at:started+125000,value:result})
 };
 const read=()=>verifyLevelLifecycleReceipt(bytes(s.grant),'2',files,proof);
 const reduced=read();
 assert.equal(reduced.result.slot,2);
 assert.equal(reduced.slot,2);
 assert.equal(reduced.managementRestored,true);
 assert.equal(reduced.result.deploymentEnabled,false);
 for(const privateData of [s.grant.asmRequest,s.grant.wizardFixture,s.ref.running,s.ref.saved,s.ref.boot,s.ref.point])
  assert.ok(!JSON.stringify(reduced).includes(privateData));
 for(const k of ['boot','saved','running','config','point']){
  proof.after[k]=hash('drift');assert.throws(read);proof.after[k]=s.ref[k];
 }
 for(const k of ['closed','intent','result']){
  const b=proof.asm[k];delete proof.asm[k];assert.throws(read);proof.asm[k]=b;
 }
 assert.throws(()=>verifyLevelLifecycleReceipt(bytes(s.grant),'1',files,proof));
 const output=JSON.parse(files[key+'-result']);
 output.value.slot=1;files[key+'-result']=bytes(output);assert.throws(read);
});

test('workflow94 isolates only copy two and never journals success after lost supervision or a changed prior receipt',async()=>{
 const subject=new URL('rc94-attended.mjs?level-second-test',import.meta.url).href;
 const s={hash,scope,levelGuards,paths:[]};
 const mocks={
  'node:fs':'export const readFileSync=x=>{s.paths.push(x.pathname);return x.pathname},lstatSync=()=>{},writeFileSync=()=>{throw Error()}',
  'node:os':'export const userInfo=()=>({homedir:"/fixture"})',
  'node:child_process':'export const spawnSync=()=>{throw Error("no dispatch")}',
  '../lib/rc91-studio-policy.mjs':'export const trialGrant=()=>structuredClone(s.grant)',
  '../lib/rc88-saved-config.mjs':'export const sha=s.hash,verifyDirectory=()=>{},syncDir=()=>{},writePrivate=(f,b)=>s.log.push([f,JSON.parse(b).value])',
  '../scripts/rc94-audit.mjs':'export const sandboxClosure=()=>({activeSandboxHolds:0})',
  '../lib/rc94-admission.mjs':'export const poolImplementation=()=>"test"',
  './rc94-live.mjs':'export const recoveryCode=()=>"test"',
  './rc94-isolated.mjs':'export const connect=(_a,_b,_c,i)=>i,isolatedModule=(...args)=>s.guard(...args),isolated=()=>{throw Error()},isolatedCopy=isolated,observe=isolated',
  './level107-prerequisite.mjs':'export const priorLevel107=(...args)=>s.prior(...args)',
  './level107-second.mjs':'export const levelGuards=s.levelGuards,secondLevelFixture107=()=>s.scope,secondLevelLifecycle107=(...args)=>s.lifecycle(...args)'
 };
 globalThis.levelSecondMock=s;
 const hook=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(mocks,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent('const s=globalThis.levelSecondMock;'+mocks[name])};
  return next(name,ctx);
 }});
 try{
  const {exercise,trialCode}=await import(subject);
  const code=trialCode();
  for(const file of ['level107-lifecycle.mjs','level107-inventory.py','level107-second.mjs','level107-prerequisite.mjs'])
   assert.ok(s.paths.some(p=>p.endsWith('/'+file)));
  s.prior=(grant,side,operation,fixture)=>secondLevelTarget107(grant,side,operation,fixture,s.proof);
  s.guard=async(link,index,ref,mode,work)=>{
   assert.deepEqual([link,index,ref,mode],[1,1,s.ref,'guard']);
   const result=await work(['fixture'],'client',async()=>{
    if(s.fault==='revoked')s.grant.code=hash('revoked');
    if(s.fault==='prior')s.proof.result=bytes({});
   });
   if(s.fault==='release')throw Error('release');
   return result;
  };
  s.lifecycle=async(args,permit,ref,saved)=>{
   assert.deepEqual([args,ref,saved],[['fixture'],s.ref,s.grant.references[1].saved]);
   for(const action of levelGuards)assert.equal(await permit(action),true);
   return {...s.result,...(s.fault==='identity'?{slot:1}:{})};
  };
  const invoke=()=>exercise('workflow94','unused',[],hash('anchor'),step,'2');
  for(const fault of ['none','revoked','prior','release','identity']){
   const data=trialData(code);
   Object.assign(s,{grant:data.grant,ref:data.ref,proof:data.proof,result:await execute(),log:[],fault});
   if(fault==='none'){
    assert.equal((await invoke()).slot,2);
    assert.equal(s.log.length,6);
    assert.deepEqual(s.log.slice(1,-1).map(([,v])=>v.action),levelGuards);
   }else{
    await assert.rejects(invoke());
    assert.ok(!s.log.some(([file])=>file.endsWith('-result.json')));
   }
  }
 }finally{hook.deregister();delete globalThis.levelSecondMock}
});

test('unchanged APM startup files need no invented ASM stanza and never tolerate a byte of drift',()=>{
 const {grant,ref}=trialData();
 const shell=secondLevelProgram107(ref,grant.references[1].saved);
 const marker="/usr/bin/python -E -S -B -c '";
 const parser=shell.split(marker)[1].split("' \"$@\"")[0];
 const prepared='sys provision asm {\n    level nominal\n}\nsys provision ltm {\n    level nominal\n}\n';
 const changed=prepared.replace('level nominal','level minimum');
 const files=['#TMSH-VERSION: 17.5.1.6\n',prepared.replace('asm','apm')];
 const pair=values=>hash(values.map((s,i)=>hash(s)+'  /config/bigip'+(i?'_base':'')+'.conf\n').join(''));
 function inspect(phase,current,saved=files,expected=files){
  const program=parser.replace(/def startup\(path\):[\s\S]*?def pair/,
   'import json\nfixture=json.loads(os.environ["LEVEL_FIXTURE"])\ndef startup(path):\n return fixture[1 if path.endswith("_base.conf") else 0].encode("ascii")\ndef pair');
  assert.ok(!program.includes('os.open')&&program.includes('need(pair(files)==stored==saved)'));
  const r=spawnSync(process.platform==='win32'?'python':'python3',['-E','-S','-B','-c',program,
   phase,hash(prepared),hash(current),pair(expected),pair(files)],
   {input:current,env:{...process.env,LEVEL_FIXTURE:JSON.stringify(saved)},encoding:'utf8',timeout:7500,windowsHide:true});
  assert.ifError(r.error);
  assert.equal(r.stderr,'');
  return r.status;
 }
 assert.equal(inspect('nominal',prepared),0);
 assert.equal(inspect('minimum',changed),0);
 assert.notEqual(inspect('minimum',prepared),0);
 assert.notEqual(inspect('nominal',changed),0);
 assert.notEqual(inspect('nominal',prepared+'\n'),0);
 assert.notEqual(inspect('minimum',changed.replace('ltm','apm')),0);
 for(const s of [[files[0]+'\n',files[1]],[files[0],prepared],[files[0],changed],files.toReversed()]){
  assert.notEqual(inspect('minimum',changed,s,s),0);
  assert.notEqual(inspect('nominal',prepared,s),0);
 }
});
