// A stale node plan and a single independent VLAN edit under one attended
// reservation. The supervisor selects commands, ordering, probes and exact
// inverses. The worker can request only the next expected protocol frame.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {isAbsolute,join,dirname} from 'node:path';
import {readFileSync} from 'node:fs';
import {privatePaths} from '../lib/controller-store.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {decodeInventory,hash} from '../lib/live-verify.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {compileProposal,qualifyTransaction} from '../lib/verified-plan.mjs';
import {attendedLines,builder} from './temporal-attended.mjs';
import {driftCase} from './qa106-fixtures.mjs';
import {wizardHttp} from './attended-http.mjs';

const check=x=>{if(!x)throw Error('DRIFT_UNCONFIRMED')};
const snapshot=/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/;
const candidate=driftCase.change,intervening=driftCase.intervening;
const inverseNode='delete ltm node /Common/studio_trial_node';
const inverseVlan='delete net vlan /Common/studio_trial_transit';
const healthy='A'.repeat(16);
export function driftScope(platform){
 return ['win32','linux','docker'].includes(platform)?
  hash(JSON.stringify(['drift106',platform,driftCase,inverseNode,inverseVlan])):null;
}

function launch({node,folder,storage,platform,child}){
 const opts={stdio:['pipe','pipe','pipe'],timeout:360000,windowsHide:true};
 if(platform==='docker')return spawn(process.execPath,['test/temporal-pipe.mjs',storage,'recover'],opts);
 const win=platform==='win32';
 check([node,folder,storage,child].every(x=>isAbsolute(x))&&child.endsWith('/drift106-child.mjs')&&
  node.endsWith(win?'/node.exe':'/node'));
 if(win)check(/^\/mnt\/[a-z]\//.test(storage)&&node===join(folder,'node.exe')&&child===join(folder,'../drift106-child.mjs'));
 for(const name of ['drift106-child.mjs','temporal-child.mjs']){
  const read=path=>readFileSync(path,'utf8').replaceAll('\r\n','\n');
  check(hash(read(join(dirname(child),name)))===hash(read(new URL(name,import.meta.url))));
 }
 const dir=join(storage,'recover');
 if(!win)privatePaths(dir,[],true);
 return spawn(node,[win?'../drift106-child.mjs':child,win?dir[5].toUpperCase()+':'+dir.slice(6):dir],{...opts,cwd:folder});
}

export function checkDrift(summary,samples){
 const history=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];
 check(same(samples,Array(9).fill(healthy))&&same(summary,{
  candidate:hash(candidate),intervening:hash(intervening),stale:'DRIFT',
  delivery:['RETAINED','NOT_SENT','RESTORED','RETAINED','RESTORED'],
  node:history,vlan:history,staleHistory:['REVIEWED'],staleStage:'SUPERSEDED',
  freshReceipt:true,replayRejected:true
 }));
 return {...summary,samples};
}

export async function driftTrial(spec,guest,client,confirm,ref,stage){
 const {platform}=spec;
 check(driftScope(platform)&&driftCase.remedy===candidate);
 const make=await builder();
 function proposal(change,undo){
  const rows=compileProposal(change);
  check(rows.length===1&&rows[0].create&&undo==='delete '+rows[0].key);
  return {rows,plan:{format:2,change,undo}};
 }
 const node=proposal(candidate,inverseNode),vlan=proposal(intervening,inverseVlan),samples=[];
 let baseline,retained,active;
 await confirm();
 const app=launch(spec),exit=once(app,'close');
 app.stdin.on('error',()=>{});
 app.stderr.on('data',chunk=>{
  const hint=chunk.toString().match(/DRIFT106 [a-z]{1,25} [A-Z_]{2,35}/);
  if(hint)console.error('Qualification step',hint[0]);
 });
 const lines=attendedLines(app,()=>active)[Symbol.asyncIterator]();
 const send=data=>app.stdin.write(JSON.stringify(data)+'\n');
 async function receive(type){
  for(;;){
   const {done,value}=await lines.next();
   check(!done&&value.length<2048);
   const message=JSON.parse(value);
   await confirm();
   if(message.type==='confirm'){send({ok:true});continue}
   check(message.type===type);
   return message;
  }
 }
 async function sample(phase){
  check((await receive('probe')).phase===phase);
  const value=wizardHttp(client,stage);
  samples.push(value);
  send({passed:value===healthy});
  // On a failed check stop the session. A pending guest restores on EOF,
  // and only the independently guarded inverse can remove a retained edit.
  check(value===healthy);
 }
 async function exchange(entry,mode,{stale=false,local=false}={}){
  const {plan,rows}=entry,program=make(mode,plan,rows);
  check(!active);
  if(!local)check((await receive('open')).hash===hash(program));
  await confirm();
  const channel=active=openGuest(guest,program),closed=once(channel,'close');
  const stream=createInterface({input:channel.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  const forward=line=>{if(!local)send({line})};
  const next=async()=>{
   const {done,value}=await stream.next();
   check(!done&&value.length<=45000000);
   return value;
  };
  async function expect(word){
   check(await next()===word);
   forward(word);
  }
  async function verb(word){
   if(!local)check((await receive('verb')).verb===word);
   await confirm();
   // If an acknowledgement is lost after RESTORE, never repeat it.
   if(word==='RESTORE'){
    check(entry===retained);
    retained=null;
   }
   channel.stdin.write(word+'\n');
  }
  try{
   const first=await next(),snap=first.slice(4);
   check(first.startsWith('PTY ')&&snapshot.test(snap));
   baseline??=snap;
   check(snap===(stale?vlan.plan.changed:mode==='rollback'?plan.changed:baseline));
   const info=await next();
   check(/^INFO [0-9a-f]{64} [0-9a-f]{64}$/.test(info));
   const [,boot,untouched]=info.split(' ');
   check(boot===ref.boot);
   const encoded=await next(),raw=decodeInventory(encoded),digest=hash(raw);
   if(stale){
    // Refuse even to open a deployment channel for the stale node.
    check(entry===node&&mode==='inspect'&&retained===vlan&&snap!==baseline&&digest!==node.before);
   }else if(!plan.original){
    check(mode==='inspect');
    plan.original=snap;
    plan.untouched=untouched;
    entry.before=digest;
   }else{
    check(untouched===plan.untouched&&digest===(mode==='rollback'?entry.after:entry.before));
   }
   if(mode==='inspect'){
    // Ensure DRIFT is the actual refusal, independent of a malformed
    // proposal, unsupported configuration or missing rollback.
    check((await qualifyTransaction(raw,plan.change,snap)).undo===plan.undo);
   }
   if(mode==='rollback')readback(rows,raw,plan.undo);
   forward(first);forward(info);forward(encoded);
   if(mode==='inspect')await expect('CLOSED');
   else{
    await expect('READY');
    if(mode==='rollback'){
     await verb('RESTORE');
     await expect('RESTORED');
    }else{
     check(!retained&&!stale&&!local);
     await sample('before');
     if(mode==='review'){
      await verb('CLOSE');
      await expect('CLOSED');
     }else{
      check(mode==='deploy'&&!plan.changed);
      await verb('APPLY');
      const applied=await next(),changed=applied.slice(8);
      check(applied.startsWith('APPLIED ')&&snapshot.test(changed)&&changed!==baseline);
      const inventory=await next(),post=decodeInventory(inventory);
      readback(rows,post,plan.undo);
      plan.changed=changed;
      entry.after=hash(post);
      check(entry.after!==entry.before);
      forward(applied);forward(inventory);
      await expect('REVERSIBLE');
      await sample('after');
      await verb('RETAIN');
      // Also guard a lost RETAIN reply. Emergency rollback requires the
      // exact observed post-image before its one permitted RESTORE verb.
      retained=entry;
      await expect('RETAINED');
     }
    }
   }
   check((await stream.next()).done&&(await closed)[0]===0);
   if(!local)send({closed:0});
  }finally{
   channel.stdin.end();
   await closed;
   active=null;
  }
  if(mode==='rollback'&&!local)await sample('before');
 }
 async function review(entry){
  await exchange(entry,'inspect');
  await exchange(entry,'review');
 }
 async function deploy(entry){
  await exchange(entry,'inspect');
  await exchange(entry,'deploy');
 }
 try{
  send({platform,target:ref.target,candidate,intervening});
  stage('drift-original-review');
  await review(node);
  stage('drift-intervention');
  await review(vlan);
  await deploy(vlan);
  stage('drift-stale');
  await exchange(node,'inspect',{stale:true});
  const refusal=await receive('refused');
  check(refusal.reason==='DRIFT'&&refusal.delivery==='NOT_SENT');
  stage('drift-reverse-intervention');
  await exchange(vlan,'rollback');
  stage('drift-fresh-review');
  await review(node);
  await deploy(node);
  stage('drift-reverse-fresh');
  await exchange(node,'rollback');
  const {summary}=await receive('complete');
  app.stdin.end();
  check((await lines.next()).done&&(await exit)[0]===0&&!retained);
  await exchange(node,'inspect',{local:true});
  await confirm();
  return {platform,drift:checkDrift(summary,samples)};
 }finally{
  app.stdin.end();
  if(app.exitCode===null&&app.signalCode===null)app.kill();
  try{await exit}finally{
   if(retained){
    stage('drift-emergency-inverse');
    await exchange(retained,'rollback',{local:true});
    await exchange(node,'inspect',{local:true});
   }
  }
 }
}
