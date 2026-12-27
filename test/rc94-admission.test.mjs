import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {priorityDigests} from '../lib/pool-priority-adapter.mjs';
import {deploymentJournal} from '../lib/rc88-deployment-journal.mjs';
import {runIsolatedPool,runQualifiedPool} from '../lib/rc94-pool-controller.mjs';
const hash=text=>createHash('sha256').update(text).digest('hex');
const fixture={requestId:'priority',target:'fixture',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,profile:hash('pre'),
 baseline:hash('baseline'),expected:hash('edited'),...priorityDigests,
 postProfile:hash('post'),servicePlan:hash('A-B-A'),adapter:hash('adapter')};
const epoch=hash('epoch');
import fs from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openJournal} from '../lib/execution-journal.mjs';
import {poolImplementation,evaluateDeployment} from '../lib/rc94-admission.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

// Only intercept metadata for one non-existent policy path in this test process.
// Never create anything in /etc or contact a network device.
for(const fault of ['success','lost','health','revoked'])test('private deployment channel / '+fault,
 {skip:process.platform!=='linux'||process.getuid()===0,timeout:12000},async t=>{
 const dir=fs.mkdtempSync(join(tmpdir(),'mcp-host-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'controller.sqlite'),store=join(dir,'service.sqlite');
 const identity=path=>{
  fs.chmodSync(path,0o600);
  const {dev:device,ino:inode}=fs.lstatSync(path,{bigint:true});
  return {path,device,inode};
 };
 const j=openJournal(path);
 t.after(()=>j.close());
 const db=new DatabaseSync(store);
 deploymentJournal(db);db.close();
 const ledger=new DatabaseSync(join(dir,'deploy.sqlite'));
 t.after(()=>ledger.close());
 const journal=deploymentJournal(ledger);
 const now=Date.now();
 const plan={...fixture,adapter:poolImplementation()};
 const key=j.approve(plan,'reviewer',now+60000);
 j.begin(plan);j.record(key,'CANCELLED');

const scope=readinessScope(plan);
const {target,version,build,ha,baseline,proposal,inverse,profile,servicePlan,adapter}=plan;
const applied=plan.expected;
const records={
  offline:{scope,at:now-4000,status:'PASS',strict:true,rollback:true,unresolved:0},
  native:{scope,validationOnly:true,deploymentApproved:false,reviewRequired:false,risk:'READY_FOR_REVIEW',expires:now+60000,at:now-4000,state:'verified',native:'NATIVE_PASS',agreement:'BOTH_PASS',
    unchanged:true,rehearsed:true,profile,proposal,inverse,fullBaseline:baseline},
  recovery:{scope,at:now-4000,method:'live',postProfile:plan.postProfile,before:baseline,applied,readback:applied,restored:baseline,
    partialFailureRestored:true,timeoutReconciled:true,baselineFailures:0,changeFailures:0,restorationFailures:0,serviceAfterApply:'PASS',serviceAfterRestore:'PASS'},
  qualification:{scope,at:now-4000,transport:'MCP',independentReview:'PASS',reviewer:'assessor',adapter,auditReady:true,recoveryReady:true},
  approval:{scope,at:now-3000,reviewer:'reviewer',authorized:true,decision:'APPROVED',purpose:'deployment',
    consumed:false,expires:now+50000},
  reservation:{scope,at:now-2500,target,adapter,epoch:profile,exclusive:true,ownersFenced:true,expires:now+10000},
  service:{scope,at:now-2000,target,servicePlan,status:'PASS',failedAttempts:0,required:16,passed:16},
  inspection:{scope,at:now-1000,target,ha,active:true,ready:true,settled:true,version,build,profile,baseline}
};
 const file=join(dir,'policy'),base='/etc/insight-studio',name=base+'/production-pool94.json';
 const ticket={format:'studio.production.pool94',uid:process.getuid(),scope,adapter,records:hash(JSON.stringify(records)),issued:now,expires:now+9000};
 fs.writeFileSync(file,JSON.stringify(ticket)+'\n',{mode:0o640});
 const {lstatSync,realpathSync,openSync,fstatSync}=fs;
 let uid=0,fd;
 t.mock.method(fs,'realpathSync',(p,...args)=>p===name?p:realpathSync(p,...args));
 t.mock.method(fs,'openSync',(p,...args)=>p===name?(fd=openSync(file,...args)):openSync(p,...args));
 t.mock.method(fs,'lstatSync',(p,...args)=>p===name?lstatSync(file,...args):p===base?lstatSync('/etc',...args):lstatSync(p,...args));
 t.mock.method(fs,'fstatSync',(f,...args)=>{
  const stat=fstatSync(f,...args);
  if(f===fd)stat.uid=BigInt(uid);
  return stat;
 });
 const gate=()=>evaluateDeployment(plan,records).deploymentEnabled;
 assert.equal(gate(),true);
 uid=process.getuid();assert.equal(gate(),false);uid=0;
 fs.chmodSync(file,0o660);assert.equal(gate(),false);fs.chmodSync(file,0o640);
 records.approval.reviewer='someoneElse';assert.equal(gate(),false);records.approval.reviewer='reviewer';
 records.recovery.partialFailureRestored=false;assert.equal(gate(),false);records.recovery.partialFailureRestored=true;
 assert.equal(gate(),true);

 let running=plan.baseline,issued=false,claimed=false;
 const writes=[];
 const device={
  inspect(q){
   const before=running===plan.baseline;
   return {...q,exclusive:true,priority:before?5:15,active:true,settled:true,ready:true,
    license:'VERIFIED',ha:plan.ha,version:plan.version,build:plan.build,
    running,profile:fault==='stale'?hash('other'):before?plan.profile:plan.postProfile};
  },
  probe(q){
   return {...q,exclusive:true,responses:(q.phase==='changed'?'B':'A').repeat(16),
    failedAttempts:fault==='health'&&q.phase==='changed'?1:0};
  },
  commitIfCurrent(tx){
   assert.ok(claimed&&issued);
   const {before,after,profile,postProfile,digest,command,...binding}=tx;
   writes.push(tx.op);
   if(fault==='inverse'&&tx.op==='inverse')throw Error();
   running=after;
   if(fault==='lost'&&tx.op==='apply')throw Error();
   return {...binding,exclusive:true,atomic:true,settled:true,before,after,profile,postProfile,digest,status:'CONFIRMED'};
  }
 };
 const authority={checkOriginal:()=>true,consumeDeploymentApproval(){
  if(fault==='revoked')fs.unlinkSync(file);
  return issued?false:issued=true;
 },claimDispatch(){return issued&&!claimed?(claimed=true):false}};
 const context={controller:{journal,authority},service:{controller:identity(path),storage:identity(store),authority,openQualifiedDevice:()=>device}};
 const result=await runQualifiedPool(plan,records,context);
 assert.equal(result.status,fault==='success'?'VERIFIED':fault==='revoked'?'CANCELLED':'RECOVERED');
 assert.deepEqual(writes,fault==='success'?['apply']:fault==='revoked'?[]:['apply','inverse']);
 assert.equal(journal.status(scope),result.status);
 const replay=await runQualifiedPool(plan,records,context);
 assert.notEqual(replay.status,'VERIFIED');
 assert.ok(writes.length<=(fault==='success'?1:fault==='revoked'?0:2));
});
