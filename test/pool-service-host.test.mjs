import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,chmodSync,lstatSync,writeFileSync,renameSync,linkSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {deploymentJournal} from '../lib/rc88-deployment-journal.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {openPoolMcp} from '../lib/rc88-deployment-mcp.mjs';
import {openJournal} from '../lib/execution-journal.mjs';
import {withControllerLock} from '../lib/rc88-controller-lock.mjs';
import {openServiceJournal,runPoolService,withManagementSession} from '../lib/pool-service-host.mjs';

const plan={requestId:'once',target:'fixture',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,profile:'a'.repeat(64),
 baseline:'b'.repeat(64),expected:'c'.repeat(64),proposal:'d'.repeat(64),inverse:'e'.repeat(64),
 postProfile:'f'.repeat(64),servicePlan:'1'.repeat(64),adapter:'2'.repeat(64)};
const scope=readinessScope(plan),epoch='3'.repeat(64);
const linux={skip:process.platform!=='linux'||process.getuid()===0,timeout:15000};
test('production MCP host refuses the current release before accessing storage or device',async()=>{
 const host=new Proxy({},{get(){throw Error('Unexpected activation')}});
 const result=await runPoolService(plan,{},host);
 assert.equal(result.dispatched,false);
 assert.ok(result.blockers.includes('PRODUCTION_DISABLED'));
});

function store(t){
 const dir=mkdtempSync(join(tmpdir(),'pool-service-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'service.sqlite');
 const db=new DatabaseSync(path);
 deploymentJournal(db);
 db.close();
 chmodSync(path,0o600);
 const file=lstatSync(path,{bigint:true});
 return {path,device:file.dev,inode:file.ino};
}
for(const fault of ['wrong identity','link','replaced','permissions','empty','uninitialized']){
 test('service journal refuses '+fault,linux,t=>{
  const pin=store(t);
  const handle=openServiceJournal(pin);
  t.after(()=>handle.close());
  if(fault==='wrong identity')pin.inode++;
  if(fault==='link')linkSync(pin.path,pin.path+'.link');
  if(fault==='replaced'){
   renameSync(pin.path,pin.path+'.old');
   writeFileSync(pin.path,'unrelated',{mode:0o600});
   assert.throws(()=>handle.begin(plan));
   assert.equal(readFileSync(pin.path,'utf8'),'unrelated');
  }
  if(fault==='permissions')chmodSync(pin.path,0o644);
  if(fault==='empty')writeFileSync(pin.path,'');
  if(fault==='uninitialized'){
   const d=new DatabaseSync(pin.path);
   d.exec('DROP TABLE deployment_events; DROP TABLE deployments');
   d.close();
  }
  assert.throws(()=>openServiceJournal(pin));
 });
}

// Abruptly exit at the adapter boundary, without finally blocks or flushing
// a success receipt. The private target is entirely in memory.
const fixture=`
import {servePoolMcp} from '${new URL('../lib/pool-mcp-service.mjs',import.meta.url)}';
import {openServiceJournal} from '${new URL('../lib/pool-service-host.mjs',import.meta.url)}';
const [phase,path,device,inode]=process.argv.slice(1);
const journal=openServiceJournal({path,device:BigInt(device),inode:BigInt(inode)});
const plan=${JSON.stringify(plan)},epoch=${JSON.stringify(epoch)};
let running=plan.baseline;
const adapter={async call(name,args){
 const r={...args,exclusive:true};
 if(args.op==='inspect')return {...r,ready:true,active:true,settled:true,license:'VERIFIED',
  ha:plan.ha,version:plan.version,build:plan.build,running,profile:running===plan.baseline?plan.profile:plan.postProfile};
 if(args.op==='probe')return {...r,status:'PASS',passed:2,failedAttempts:args.phase==='changed'?1:0};
 if(args.op===phase)process.exit(76);
 running=plan.expected;
 return {...r,status:'CONFIRMED'};
}};
await servePoolMcp({input:process.stdin,output:process.stdout,plan,epoch,journal,adapter,
 authority:{checkOriginal:()=>true,claimDispatch:()=>true}});
`;
for(const phase of ['apply','inverse'])test('lost MCP service at '+phase+' holds durable reservation',linux,async t=>{
 const pin=store(t);
 const child=spawn(process.execPath,['--input-type=module','-e',fixture,phase,pin.path,String(pin.device),String(pin.inode)],
  {stdio:['pipe','pipe','inherit'],env:{}});
 t.after(()=>{if(child.exitCode===null)child.kill()});
 const exited=once(child,'exit');
 const client=await openPoolMcp(plan,epoch,child);
 await client.inspect();await client.probe('baseline');await client.inspect();
 if(phase==='apply')await assert.rejects(client.apply());
 else{
  await client.apply();
  await client.inspect();await assert.rejects(client.probe('changed'));await client.inspect();
  await assert.rejects(client.inverse());
 }
 assert.deepEqual(await exited,[76,null]);
 const next=openServiceJournal(pin);
 try{
  assert.equal(next.status(scope),phase==='apply'?'DISPATCHING':'RESTORING');
  assert.throws(()=>next.begin(plan));
  assert.throws(()=>next.begin({...plan,requestId:'replacement'}));
  assert.throws(()=>next.record(scope,'RECOVERED'));
 }finally{next.close()}
});

test('management session excludes attended operations and refuses changed or held controllers',linux,async t=>{
 const dir=mkdtempSync(join(tmpdir(),'management-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'controller.sqlite');
 const j=openJournal(path);
 t.after(()=>j.close());
 chmodSync(path,0o600);
 const {dev:device,ino:inode}=lstatSync(path,{bigint:true});
 const identity={path,device,inode};
 let entries=0;
 const enter=()=>withManagementSession(identity,()=>{entries++});
 await assert.rejects(enter()); // An empty journal is not the enrolled controller.
 const key=j.approve(plan,'reviewer',Date.now()+60000);
 j.begin(plan);
 await assert.rejects(enter());
 j.record(key,'CANCELLED');
 await assert.rejects(withManagementSession({...identity,inode:inode+1n},()=>{entries++}));
 await withControllerLock(path,()=>assert.rejects(enter(),{code:'STUDIO_CONTROLLER_BUSY'}));
 assert.equal(entries,0);
 await withManagementSession(identity,async current=>{
  assert.equal(current(),true);
  await assert.rejects(withControllerLock(path,()=>{entries++}),{code:'STUDIO_CONTROLLER_BUSY'});
 });
 await assert.rejects(withManagementSession(identity,()=>{throw Error('peer closed')}),/peer closed/);
 await enter();
 const more={...plan,requestId:'next'};
 await assert.rejects(withManagementSession(identity,async current=>{
  const second=j.approve(more,'reviewer',Date.now()+60000);
  j.begin(more);
  j.record(second,'QUARANTINED');
  assert.throws(current);
 }));
 await assert.rejects(enter());
 assert.equal(entries,1);
});
