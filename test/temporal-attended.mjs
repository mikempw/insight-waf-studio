// Test-only transport. One retained priority change, one crash and the
// exact inverse. Never accept a guest command or a path from the worker.
import {registerHooks} from 'node:module';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {readFileSync} from 'node:fs';
import {setTimeout as delay} from 'node:timers/promises';
import {isDeepStrictEqual as same} from 'node:util';
import {openGuest} from '../lib/plan-runtime.mjs';
import {change,undo,hash} from '../lib/live-verify.mjs';
import {compileProposal} from '../lib/verified-plan.mjs';
import {trialHttp} from './rc50-journal.mjs';

const check=x=>{if(!x)throw Error('TRIAL_UNCONFIRMED')};
const snapshot=/^17\.5\.1\.6 0\.0\.25 (?:nominal|minimum|dedicated) Standalone(?: [a-f0-9]{64}){3}$/;
const actor=new URL('../lib/plan-mcp.mjs?attended-frame',import.meta.url);
// Expose the checked-in private script builder only to this test.
export async function builder(){
 const hook=registerHooks({load(url,ctx,next){
  if(url!==actor.href)return next(url,ctx);
  return {format:'module',shortCircuit:true,source:readFileSync(actor,'utf8')+'\nexport {guestProgram};'};
 }});
 try{return (await import(actor.href)).guestProgram}finally{hook.deregister()}
}
export const temporalScope=platform=>['win32','linux','docker'].includes(platform)?
 hash(JSON.stringify([platform,change,undo,'retained-before-ack'])):null;

// Forward a worker abort even while the supervisor awaits the next guest
// frame. The guest may itself be waiting for a verb. Ending its input is
// the only action allowed outside the authorized, sequential request loop.
export function attendedLines(app,currentGuest){
 const lines=createInterface({input:app.stdout,crlfDelay:Infinity});
 const end=()=>{
  const stream=currentGuest()?.stdin;
  if(stream&&!stream.writableEnded)stream.end();
 };
 lines.on('line',line=>{if(line==='{"type":"eof"}')end()});
 lines.once('close',end);
 app.stdin.on('error',end);
 return lines;
}

function launch({platform,folder,storage,node,child},mode){
 check(temporalScope(platform)&&['deploy','recover'].includes(mode));
 const opts={stdio:['pipe','pipe','pipe'],timeout:210000,windowsHide:true};
 if(platform==='docker')return spawn(process.execPath,['test/temporal-pipe.mjs',storage,mode],opts);
 check(folder.startsWith('/')&&node.startsWith('/')&&child.startsWith('/')&&storage.startsWith('/'));
 const exe=platform==='win32'?'node.exe':'node';
 check(node.endsWith('/'+exe)&&child.endsWith('/temporal-child.mjs'));
 // A Windows child starts in its NTFS package. Use package-relative QA
 // paths for its private sibling, never pass a shell command to WSL.
 return spawn(node,[platform==='win32'?'../temporal-child.mjs':child,mode,
  platform==='win32'?storage.slice(5,6).toUpperCase()+':'+storage.slice(6):storage],{...opts,cwd:folder});
}
export async function temporalTrial(spec,guest,client,confirm,ref,stage){
 const {platform}=spec;
 const make=await builder(),rows=compileProposal(change);
 const plan={change,undo,format:2};
 const samples=[],actions=[],history=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];
 const phases=['before','before','after','after','before'];
 const order=['inspect','review','inspect','deploy','rollback'];
 const verbs=['CLOSE','APPLY','RETAIN','RESTORE'];
 let channel,lines,closed,mode,app,crashed=false,restored=false;
 function send(data){app.stdin.write(JSON.stringify(data)+'\n')}
 async function frame(end){
  while(true){
   const data=await lines.next();
   if(data.done)break;
   const line=data.value;
   check(line.length<=45000000);
   if(line.startsWith('PTY ')){
    const snap=line.slice(4);
    check(snapshot.test(snap));
    if(!plan.original)plan.original=snap;
    check(snap===(mode==='rollback'?plan.changed:plan.original));
   }
   if(line.startsWith('INFO ')){
    const digest=line.split(' ')[2];
    check(/^[a-f0-9]{64}$/.test(digest));
    if(!plan.untouched)plan.untouched=digest;
    check(plan.untouched===digest);
   }
   if(line.startsWith('APPLIED ')){
    check(mode==='deploy'&&!plan.changed&&snapshot.test(line.slice(8)));
    plan.changed=line.slice(8);
    check(plan.changed!==plan.original);
   }
   send({line});
   if(!end&&['READY','REVERSIBLE','MONITOR_FAILED','INVENTORY_FAILED'].includes(line)){
    console.error('Qualification step',mode,line);
    return;
   }
  }
  const [code]=await closed;
  channel=null;
  send({closed:code});
  check(end&&code===0);
 }
 for(const pass of ['deploy','recover']){
  await confirm();
  stage('temporal-'+pass);
  app=launch(spec,pass);
  const exit=once(app,'close');
  const requests=attendedLines(app,()=>channel);
  app.stderr.on('data',chunk=>{
   const hint=chunk.toString().match(/Temporal trial stopped at ([a-z-]{1,30})/);
   if(hint)console.error('Qualification step',hint[1]);
  });
  send({platform,target:ref.target});
  try{
   for await(const line of requests){
    check(line.length<1024);
    const r=JSON.parse(line);
    await confirm();
    if(r.type==='confirm')send({ok:true});
    else if(r.type==='open'){
     check(!channel&&order.length>0);
     mode=order.shift();
     check((mode==='rollback')===(pass==='recover'));
     const program=make(mode,plan,rows);
     check(r.hash===hash(program));
     actions.push(mode);
     stage('frame-'+mode);
     channel=openGuest(guest,program);
     closed=once(channel,'close');
     lines=createInterface({input:channel.stdout})[Symbol.asyncIterator]();
     await frame(mode==='inspect');
    }else if(r.type==='eof'){
     if(!channel)continue;
     if(!channel.stdin.writableEnded)channel.stdin.end();
     const [code]=await closed;
     channel=null;
     send({closed:code});
     console.error('Qualification step',mode,'early EOF');
    }else if(r.type==='verb'){
     // Allow only the prevalidated emergency inverse on an unsuccessful
     // readback/probe. This branch cannot satisfy the success transcript.
     if(channel&&mode==='deploy'&&r.verb==='RESTORE'&&verbs[0]==='RETAIN'){
      verbs.shift();phases.splice(0,phases.length,'before');
     }
     check(channel&&verbs.length&&r.verb===verbs[0]);
     const verb=verbs.shift();
     if(verb==='APPLY')check(samples.length===2&&samples.every(s=>s==='A'.repeat(16)));
     if(verb==='RETAIN')check(samples.length===3&&samples[2]==='B'.repeat(16)&&plan.changed);
     channel.stdin.write(verb+'\n');
     await frame(verb!=='APPLY');
    }else if(r.type==='probe'){
     check(phases.length&&r.phase===phases.shift());
     const sample=trialHttp(client);
     console.error('Qualification step',mode,'probe',sample===(r.phase==='before'?'A':'B').repeat(16)?'confirmed':'failed');
     samples.push(sample);
     send({sample});
    }else if(r.type==='retained'){
     check(pass==='deploy'&&!channel&&!crashed&&actions.length===4&&verbs.length===1);
     crashed=true;
    }else if(r.type==='complete'){
     check(pass==='recover'&&!channel&&crashed&&!restored&&same(history,r.history)&&r.replayRejected===true);
     restored=true;
     app.stdin.end();
    }else check(false);
   }
   const [code]=await exit;
   if(pass==='deploy'){
    check(code===73&&crashed);
    stage('crash-observed');
    await delay(6000);
   }else check(code===0&&restored);
  }finally{
   if(channel){channel.stdin.end();await closed}
   app.stdin.end();
   if(app.exitCode===null&&app.signalCode===null)app.kill();
   await exit;
  }
 }
 check(!verbs.length&&!order.length&&!phases.length&&same(samples,[...'AABBA'].map(x=>x.repeat(16))));
 return {platform,actions,samples,history,crashAfterRetention:true,temporalReconciled:true,replayRejected:true};
}
