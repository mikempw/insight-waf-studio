// The actual Studio MCP server and journal handle each request. Only the
// already-retained device and the service-health replies are simulated.
// No SSH process, network socket, or customer configuration is involved.
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {existsSync} from 'node:fs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import {registerHooks} from 'node:module';
import {hash} from '../lib/live-verify.mjs';
import {planJournal} from '../lib/plan-journal.mjs';

async function controller(){
 const url=new URL('../lib/plan-mcp.mjs?retained-receipt-test',import.meta.url);
 const hook=registerHooks({resolve(specifier,context,next){
  if(context.parentURL===url.href&&specifier==='./plan-runtime.mjs')
   return {shortCircuit:true,url:'data:text/javascript,export const openGuest=(guest,program)=>guest(program)'};
  return next(specifier,context);
 }});
 try{return await import(url.href)}finally{hook.deregister()}
}
const {callPlan}=await controller();
const target=hash('test-device'),actor=hash('test-operator'),boot=hash('one-boot');
const snapshot=tag=>'17.5.1.6 0.0.25 nominal Standalone '+[tag,'ltm','network'].map(hash).join(' ');
const change='create ltm node /Common/shop-node address 192.0.2.12';
const undo='delete ltm node /Common/shop-node';
const inventory='ltm node Common/shop-node {\n    address 192.0.2.12\n}\n';
const plan={kind:'wizard-v1',format:2,actor,target,boot,change,undo,
 original:snapshot('before'),changed:snapshot('after'),untouched:hash('rest'),after:hash(inventory)};

function channel(greet,receive){
 const child=new EventEmitter(),out=child.stdout=new PassThrough();
 let ended=false;
 const reply=(...lines)=>{for(const line of lines)out.write(line+'\n')};
 const close=(lines=[],code=0)=>{
  if(ended)return;
  ended=true;
  reply(...lines);
  out.end();
  setImmediate(()=>child.emit('close',code));
 };
 child.stdin=new Writable({
  write(bytes,encoding,done){receive(bytes.toString(),reply,close);done()},
  final(done){close();done()}
 });
 greet(reply,close);
 return child;
}

function fixture(t,{fault='',legacy=false}={}){
 const db=new DatabaseSync(':memory:');
 t.after(()=>db.close());
 const journal=planJournal(db),stored={...plan};
 if(legacy)delete stored.format;
 const receipt=journal.issue(stored);
 journal.move(receipt,'REVIEWED','DISPATCHING');
 journal.move(receipt,'DISPATCHING','RETAINED');
 const sent=[],probes=[],opened=[];
 let confirmations=0;
 const host={db,actor,target,
  confirm(){
   confirmations++;
   if((fault==='revoked'&&confirmations===1)||(fault==='before-restore'&&confirmations===3))
    throw Error('ENROLLMENT_CHANGED');
  },
  probe(phase){probes.push(phase);return fault!=='unhealthy'},
  guest(program){
   opened.push('rollback');
   assert.ok(program.includes('\nformat='+(legacy?1:2)+'\n'));
   assert.ok(program.includes('\naction=rollback\n'));
   assert.ok(program.includes("reverse=('"+undo+"')"));
   let current=plan.changed;
   if(fault==='ha')current=current.replace('Standalone','In-Sync');
   if(fault==='version')current=current.replace('0.0.25','0.0.26');
   if(fault==='running')current=snapshot('drift');
   const base=fault==='inventory'?inventory.replace('192.0.2.12','192.0.2.13'):inventory;
   let encoded=Buffer.from(base).toString('base64');
   if(fault==='bad-base64')encoded+='$$';
   if(fault==='bad-padding')encoded+='=';
   if(fault==='bad-utf8')encoded=Buffer.from([0xc3,0x28]).toString('base64');
   if(fault==='nul')encoded=Buffer.from(base+'\0').toString('base64');
   if(fault==='empty')encoded='';
   return channel((reply,close)=>{
    reply('PTY '+current,'INFO '+(fault==='boot'?hash('reboot'):boot)+' '+(fault==='other'?hash('other'):plan.untouched),
     encoded);
    if(fault==='early-close')close([],1);
    else reply(fault==='inverse'?'INVERSE':'READY');
   },(verb,reply,close)=>{
    sent.push(verb);
    if(fault==='disconnect')close([],1);
    else if(fault==='wrong-ack')close(['RETAINED']);
    else if(fault==='extra-restore')close(['RESTORED','POST_DRIFT']);
    else close(['RESTORED'],fault==='exit'?1:0);
   });
  }
 };
 const rollback=overrides=>callPlan('rollback',{receipt},{...host,...overrides});
 const history=()=>db.prepare('SELECT stage FROM history WHERE id=? ORDER BY rowid').all(receipt).map(r=>r.stage);
 const status=()=>callPlan('status',{},host);
 async function consumed(){
  const count=opened.length;
  for(const action of ['rollback','deploy'])await assert.rejects(callPlan(action,{receipt},host),/CONSUMED/);
  assert.equal(opened.length,count);
 }
 return {host,journal,receipt,sent,opened,probes,rollback,status,history,consumed};
}

const retained=['REVIEWED','DISPATCHING','RETAINED'];
for(const legacy of [true,false]){
 test('a retained '+(legacy?'legacy':'format 2')+' receipt restores once and checks service',async t=>{
  const f=fixture(t,{legacy});
  assert.deepEqual(await f.status(),{status:'RETAINED',receipt:f.receipt,change,undo});
  assert.deepEqual(await f.rollback(),{status:'RESTORED'});
  assert.deepEqual(await f.status(),{status:'AVAILABLE'});
  await f.consumed();
  assert.deepEqual(f.history(),[...retained,'RESTORING','RESTORED']);
  assert.deepEqual(f.probes,['before']);
  assert.deepEqual(f.sent,['RESTORE\n']);
 });
}

test('another target, another actor and a revoked session cannot use a retained receipt',async t=>{
 const f=fixture(t,{fault:'revoked'});
 await assert.rejects(f.rollback(),/ENROLLMENT_CHANGED/);
 await assert.rejects(f.rollback({actor:hash('different user')}),/SCOPE/);
 await assert.rejects(f.rollback({target:hash('different device')}),/CONSUMED/);
 assert.deepEqual(f.opened,[]);
 assert.deepEqual(f.history(),retained);
 assert.deepEqual(await f.status(),{status:'RETAINED',receipt:f.receipt,change,undo});
});

for(const [fault,reason] of Object.entries({
 ha:'STATE',version:'STATE',running:'DRIFT',boot:'DRIFT',other:'DRIFT',inventory:'DRIFT',
 'bad-base64':'INVENTORY','bad-padding':'INVENTORY','bad-utf8':'INVENTORY',nul:'INVENTORY',empty:'INVENTORY',
 inverse:'MCPD_INVERSE_UNCONFIRMED','early-close':'MCPD_UNCONFIRMED'
})){
 test('retained rollback refuses '+fault+' before dispatch and keeps the original receipt',async t=>{
  const f=fixture(t,{fault});
  await assert.rejects(f.rollback(),{message:reason});
  assert.deepEqual(f.opened,['rollback']);
  assert.deepEqual(f.sent,[]);
  assert.deepEqual(f.probes,[]);
  assert.deepEqual(f.history(),retained);
  assert.deepEqual(await f.status(),{status:'RETAINED',receipt:f.receipt,change,undo});
 });
}

for(const [fault,reason] of Object.entries({
 'before-restore':'ENROLLMENT_CHANGED',disconnect:'RESTORED','wrong-ack':'RESTORED',
 'extra-restore':'EXIT',exit:'EXIT',unhealthy:'SERVICE'
})){
 test('retained rollback with '+fault+' keeps the target fenced and refuses replay',async t=>{
  const f=fixture(t,{fault});
  await assert.rejects(f.rollback(),{message:reason});
  assert.deepEqual(await f.status(),{status:'RESTORING',receipt:f.receipt,change,undo});
  assert.throws(()=>f.journal.issue({...plan,original:plan.changed}),/PENDING/);
  await f.consumed();
  assert.deepEqual(f.history(),[...retained,'RESTORING']);
  assert.deepEqual(f.sent,fault==='before-restore'?[]:['RESTORE\n']);
  assert.deepEqual(f.probes,fault==='unhealthy'?['before']:[]);
 });
}

// A lost acknowledgement or missing inventory must never lead to RETAIN.
// Only an explicit inventory failure permits the guarded recovery path.
for(const [fault,reason] of Object.entries({
 apply:'COMMIT_UNCONFIRMED',retain:'RETAINED',quit:'EXIT','extra-retain':'EXIT',
 'empty-reversible':'INVENTORY','empty-failed':'READBACK'
})){
 test('deployment fault '+fault+' never releases an unconfirmed change',
  {skip:!existsSync(nativePath)&&'Requires the native review engine'},async t=>{
   const db=new DatabaseSync(':memory:');
   t.after(()=>db.close());
   const probes=[],sent=[],opened=[];
   const baseline='sys global-settings { hostname sandbox.invalid }\n';
   const encode=s=>Buffer.from(s).toString('base64');
   const host={db,target,actor,confirm(){},probe(phase){probes.push(phase);return true},
    guest(program){
     const action=/^action=(inspect|review|deploy)$/m.exec(program)?.[1];
     assert.ok(action);
     opened.push(action);
     return channel((reply,close)=>{
      reply('PTY '+plan.original,'INFO '+boot+' '+plan.untouched,encode(baseline));
      if(action==='inspect')close(['CLOSED']);
      else reply('READY');
     },(verb,reply,close)=>{
      sent.push(verb);
      if(verb==='CLOSE\n')return close(['CLOSED']);
      if(verb==='APPLY\n'&&fault.startsWith('empty-'))
       return reply('APPLIED '+plan.changed,'',fault==='empty-failed'?'INVENTORY_FAILED':'REVERSIBLE');
      if(verb==='RESTORE\n'&&fault==='empty-failed')return close(['RESTORED']);
      if(verb==='APPLY\n'&&fault!=='apply')return reply('APPLIED '+plan.changed,encode(baseline+inventory),'REVERSIBLE');
      if(verb==='RETAIN\n'&&fault==='quit')return close(['RETAINED'],1);
      if(verb==='RETAIN\n'&&fault==='extra-retain')return close(['RETAINED','MONITOR_FAILED']);
      close([],1);
     });
    }
   };
   const {receipt,undo:inverse}=await callPlan('review',{change},host);
   assert.equal(inverse,undo);
   if(fault==='empty-failed'){
    assert.deepEqual(await callPlan('deploy',{receipt},host),{status:'RECOVERED_FAILURE',reason});
    assert.deepEqual(await callPlan('status',{},host),{status:'AVAILABLE'});
   }else{
    await assert.rejects(callPlan('deploy',{receipt},host),{message:reason});
    assert.deepEqual(await callPlan('status',{},host),{status:'DISPATCHING',receipt,change,undo});
   }
   for(const action of ['deploy','rollback'])await assert.rejects(callPlan(action,{receipt},host),/CONSUMED/);
   assert.deepEqual(opened,['inspect','review','inspect','deploy']);
   const unknown=fault==='apply'||fault==='empty-reversible';
   const recovery=fault==='empty-failed';
   assert.deepEqual(sent,['CLOSE\n','APPLY\n',...unknown?[]:[recovery?'RESTORE\n':'RETAIN\n']]);
   assert.deepEqual(probes,['before','before',...unknown?[]:[recovery?'before':'after']]);
  });
}
