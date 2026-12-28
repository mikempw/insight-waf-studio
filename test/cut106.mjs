// Attended disposable fixture only. The private supervisor pins the guest,
// plans, program hashes and allowed sequence. No worker-provided commands.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {performance} from 'node:perf_hooks';
import {setTimeout as delay} from 'node:timers/promises';
import {change,undo,hash,decodeInventory} from '../lib/live-verify.mjs';
import {compileProposal,qualifyTransaction} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {attendedLines,builder} from './temporal-attended.mjs';
import {wizardHttp} from './attended-http.mjs';

const check=x=>{if(!x)throw Error('CUT_UNCONFIRMED')};
const snapshot=/^17\.5\.1\.6 0\.0\.25 (?:nominal|minimum|dedicated) Standalone(?: [a-f0-9]{64}){3}$/;
const review=['inspect','review','probe-A','CLOSE'];
const apply=[...review,'inspect','deploy','probe-A','APPLY','probe-B'];
const steps={
 before:[...review,'cut'],
 commit:[...apply,'cut'],
 rollback:[...apply,'RETAIN','rollback','RESTORE','restoring','cut']
};
export function cutScope(platform,scenario){
 return ['linux','win32','docker'].includes(platform)&&Object.hasOwn(steps,scenario)?
  hash(JSON.stringify(['cut106',platform,scenario,steps[scenario],change,undo])):null;
}

function launch({node,folder,storage,platform,child},pass,timeout){
 const opts={stdio:['pipe','pipe','pipe'],timeout,windowsHide:true};
 const win=platform==='win32';
 check(child.endsWith('/cut106-child.mjs')&&node.endsWith(win?'/node.exe':'/node'));
 if(platform==='docker')return spawn(process.execPath,['test/temporal-pipe.mjs',storage,pass],opts);
 check([storage,node,folder,child].every(x=>x.startsWith('/')));
 if(win)check(/^\/mnt\/[a-z]\//.test(storage));
 const home=win?storage[5].toUpperCase()+':'+storage.slice(6):storage;
 return spawn(node,[win?'../cut106-child.mjs':child,pass,home],{...opts,cwd:folder});
}

export async function cutTrial(spec,guest,client,confirm,ref,stage){
 const {platform,scenario}=spec;
 check(cutScope(platform,scenario));
 const schedule=[...steps[scenario]],actions=[],verbs=[],samples=[];
 const history=['REVIEWED','DISPATCHING','RETAINED','RESTORING'].slice(0,{before:1,commit:2,rollback:4}[scenario]);
 const delivery=scenario==='before'?'NOT_SENT':'UNCONFIRMED';
 const replayRejected=scenario==='before'?null:true;
 const make=await builder(),rows=compileProposal(change),plan={format:2,change,undo};
 const deadline=performance.now()+380000;
 const remaining=()=>Math.floor(deadline-performance.now());
 let channel,app,mode,guestExit=null,cut=false,recovered=false,timedOut=false;
 function end(){
  if(channel&&!channel.child.stdin.writableEnded)channel.child.stdin.end();
 }
 const watchdog=setTimeout(()=>{
  timedOut=true;
  end();
  app?.kill();
 },350000);
 const emergency=setTimeout(()=>{channel?.child.kill();app?.kill()},375000);
 async function authorize(){
  check(!timedOut&&remaining()>0);
  await confirm();
  check(!timedOut&&remaining()>0);
 }
 function step(word){check(schedule.shift()===word)}
 function send(value){app.stdin.write(JSON.stringify(value)+'\n')}
 function sample(expected){
  check(remaining()>50000);
  const value=wizardHttp(client,stage);
  check(value===expected.repeat(16));
  samples.push(value);
  return value;
 }
 async function next(){
  const {value,done}=await channel.lines.next();
  check(!done&&value.length<=45000000);
  return value;
 }
 async function expect(word,forward=true){
  check(await next()===word);
  if(forward)send({line:word});
 }
 async function closed(expected,forward=true){
  end();
  check((await channel.lines.next()).done);
  const [code]=await channel.exit;
  channel=null;
  check(code===expected);
  if(forward)send({closed:code});
  return code;
 }
 async function open(action,digest){
  check(!channel);
  mode=action;
  const program=make(action,plan,rows),forward=digest!==undefined;
  check(forward?digest===hash(program):action==='inspect');
  const child=openGuest(guest,program);
  channel={child,exit:once(child,'close'),lines:createInterface({input:child.stdout})[Symbol.asyncIterator]()};
  const first=await next(),info=await next(),encoded=await next();
  check(first.startsWith('PTY ')&&snapshot.test(first.slice(4)));
  check(/^INFO [a-f0-9]{64} [a-f0-9]{64}$/.test(info));
  const base=decodeInventory(encoded);
  if(!plan.original){
   check(action==='inspect'&&forward);
   plan.original=first.slice(4);
   [,plan.boot,plan.untouched]=info.split(' ');
   plan.baseline=hash(base);
   check((await qualifyTransaction(base,change,plan.original)).undo===undo);
  }
  check(first==='PTY '+(action==='rollback'?plan.changed:plan.original));
  check(info==='INFO '+plan.boot+' '+plan.untouched);
  check(hash(base)===(action==='rollback'?plan.after:plan.baseline));
  if(forward)for(const line of [first,info,encoded])send({line});
  if(action==='inspect'){
   await expect('CLOSED',forward);
   await closed(0,forward);
  }else await expect('READY');
 }
 async function verb(value){
  step(value);
  check(channel&&mode===({CLOSE:'review',APPLY:'deploy',RETAIN:'deploy',RESTORE:'rollback'})[value]);
  if(value==='APPLY')check(remaining()>160000);
  verbs.push(value);
  await new Promise((resolve,reject)=>channel.child.stdin.write(value+'\n',e=>e?reject(e):resolve()));
  if(value==='RESTORE')return; // Never forward the inverse acknowledgement.
  if(value==='APPLY'){
   const applied=await next(),encoded=await next();
   check(applied.startsWith('APPLIED ')&&snapshot.test(applied.slice(8))&&!plan.changed);
   plan.changed=applied.slice(8);
   check(plan.changed!==plan.original);
   const base=decodeInventory(encoded);
   readback(rows,base,undo);
   plan.after=hash(base);
   send({line:applied});
   send({line:encoded});
   await expect('REVERSIBLE');
  }else{
   await expect(value==='CLOSE'?'CLOSED':'RETAINED');
   await closed(0);
  }
 }
 async function checkBaseline(label){
  await authorize();
  await open('inspect');
  await authorize();
  sample('A');
  stage('cut-'+label+'-verified');
 }
 async function run(pass){
  await authorize();
  check(remaining()>60000);
  const recovery=pass==='recover';
  app=launch(spec,pass,Math.min(210000,remaining()-10000));
  const exit=once(app,'close');
  app.stderr.on('data',b=>{
   const hint=b.toString().match(/CUT106 [a-z]{1,25}/);
   if(hint)console.error('Qualification step',hint[0]);
  });
  const requests=attendedLines(app,()=>channel?.child);
  send({platform,scenario,target:ref.target});
  try{
   for await(const line of requests){
    check(line.length<1024&&!(recovery?recovered:cut));
    const r=JSON.parse(line);
    await authorize();
    if(r.type==='confirm'){send({ok:true});continue}
    if(recovery){
     check(same(r,{type:'recovered',history,delivery,replayRejected}));
     recovered=true;
     app.stdin.end();
     continue;
    }
    if(r.type==='open'){
     const action=schedule.shift();
     check(['inspect','review','deploy','rollback'].includes(action)&&typeof r.hash==='string');
     actions.push(action);
     await open(action,r.hash);
    }else if(r.type==='probe'){
     const expected=schedule.shift();
     check(expected==='probe-A'?r.phase==='before':expected==='probe-B'&&r.phase==='after');
     send({sample:sample(expected.at(-1))});
    }else if(r.type==='verb')await verb(r.verb);
    else if(r.type==='restoring'){
     step('restoring');
     check(mode==='rollback'&&channel&&verbs.at(-1)==='RESTORE');
     send({sent:true});
    }else if(r.type==='cut'){
     step('cut');
     check(same(r.history,history)&&!schedule.length);
     cut=true;
    }else check(false);
   }
   check((await exit)[0]===(recovery?0:73)&&(recovery?recovered:cut));
  }finally{
   app.stdin.end();
   if(app.exitCode===null&&app.signalCode===null)app.kill();
   await exit;
   app=null;
  }
 }
 try{
  stage('cut-'+scenario+'-start');
  await run('deploy');
  stage('cut-process-lost');
  if(scenario==='before')check(!channel);
  else if(scenario==='commit'){
   // No RETAIN was sent. EOF runs the guest's exact inverse. A failed
   // guest cleanup produces exit 97 and invalidates this observation.
   check(mode==='deploy'&&channel&&verbs.at(-1)==='APPLY');
   guestExit=await closed(93,false);
  }else{
   check(mode==='rollback'&&channel);
   await expect('RESTORED',false);
   guestExit=await closed(0,false);
  }
  await checkBaseline('guest');
  await delay(1000);
  await run('recover');
  await checkBaseline('recovery');
  check(!timedOut&&remaining()>0&&same(samples,[...(scenario==='before'?'AAA':'AABAA')].map(c=>c.repeat(16))));
  return {platform,scenario,actions,verbs,samples,history,delivery,replayRejected,
   automaticReplay:false,guestExit,restored:true,temporalReconciled:true};
 }finally{
  end();
  if(channel)await channel.exit;
  clearTimeout(watchdog);
  clearTimeout(emergency);
 }
}
