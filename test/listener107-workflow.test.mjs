// Synthetic frames and a fresh in-memory SQLite journal only.
import assert from 'node:assert/strict';
import test from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {listenerJournal107} from '../lib/listener107-journal.mjs';
import {listenerBaseline107,modelListenerWorkflow107} from '../lib/listener107-workflow.mjs';
import {listenerVectors} from './listener107-survey.mjs';
import {listenerGuards} from './listener107-lifecycle.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const {commands,undo}=listenerVectors().at(-1);
const phases=['NETWORK','FALLBACK','LISTEN','UNLISTEN','UNFALLBACK','UNNETWORK'];
const inventory={running:hash('EMPTY'),saved:hash('base+ltm'),gtm:hash('gtm'),untouched:hash('others')};
const binding={actor:hash('actor'),target:hash('target'),grant:hash('grant'),boot:hash('boot'),
 baseline:listenerBaseline107(inventory)};

function run(edit=()=>{},stop=null,install=()=>{}){
 const db=new DatabaseSync(':memory:');
 const journal=listenerJournal107(db);
 install(db);
 let id;
 const record={...journal,create(b){id=journal.create(b);return id}};
 const model=modelListenerWorkflow107(record,binding);
 const trace=[];
 let out=model.next();
 try{
  while(!out.done){
   const frame=out.value;
   const {op,name,sequence}=frame;
   assert.equal(frame.modelOnly,true);
   assert.equal(sequence,trace.length+1);
   assert.ok(!JSON.stringify(frame).includes('/Common/'));
   trace.push(frame);
   if(stop&&stop(frame,trace)){
    model.return();
    break;
   }
   let value;
   if(op==='READ'){
    value={...inventory,binding:{...binding},state:name,profile:'17.5.1.6 0.0.25 standalone gtm,ltm nominal isolated',
     running:hash(name),exact:true};
    if(name==='LIVE'||name==='POOL')value.gtm=hash('async '+name);
   }else if(op==='GUARD')value={...binding};
   else if(op==='WAIT')value=Number(name);
   else if(op==='DNS')value={client:hash('isolated client'),elapsedMs:11000,answer:name==='ACTIVE'?'A'.repeat(16):'SILENT'};
   else if(op==='VALIDATE'||op==='PAIR')value='CLEAN';
   else assert.fail(op);
   const reply={sequence,value};
   edit(reply,frame,trace);
   out=model.next(reply);
  }
  const state=journal.inspect(id);
  assert.deepEqual(listenerJournal107(db).inspect(id),state);
  const pairs=trace.filter(f=>f.op==='PAIR').map(f=>f.name);
  if(out.done){
   assert.equal(out.value.modelOnly,true);
   for(const k of ['trafficVerified','rollbackVerified','productionApproved','deploymentEnabled'])
    assert.equal(out.value[k],false);
  }
  assert.throws(()=>journal.create(binding));
  return {state,pairs,trace,status:out.value?.status};
 }finally{db.close()}
}

test('all fourteen reservations bracket the six pinned pairs with preflight and changed-state validation',()=>{
 const {state,status,pairs,trace}=run();
 assert.equal(status,'MODEL_RESTORED');
 assert.equal(state.state,'RESTORED');
 assert.equal(state.current,binding.baseline);
 assert.deepEqual(pairs,phases);
 assert.deepEqual(trace.filter(x=>x.op==='GUARD').map(x=>x.name),listenerGuards);
 const digest=rows=>hash(rows.join('\n'));
 const all=[...commands,...undo];
 const committed=trace.filter(x=>x.op==='PAIR');
 assert.deepEqual(committed.map(x=>x.digest),phases.map((_,i)=>digest(all.slice(i*2,i*2+2))));
 const validations=trace.filter(x=>x.op==='VALIDATE');
 assert.deepEqual(validations.slice(0,5).map(x=>x.digest),[
  digest(commands),digest(commands.slice(0,2)),digest([...commands.slice(0,2),...undo.slice(4)]),
  digest(commands.slice(2,4)),digest([...commands.slice(2,4),...undo.slice(2,4)])]);
 assert.deepEqual(validations.filter(v=>v.name.startsWith('INVERSE ')).map(v=>v.digest),
  committed.slice(3).toReversed().map(v=>v.digest));
 for(const item of committed){
  assert.deepEqual(trace.slice(item.sequence-4,item.sequence-1).map(f=>f.op),['VALIDATE','GUARD','READ']);
 }
});

test('a DNS observer failure during active service triggers complete guarded recovery and preserves failure',()=>{
 for(const bad of [null,'SILENT','A'.repeat(8),'A'.repeat(15)+'B','A'.repeat(16)+'\n']){
  const {state,status,pairs}=run((r,f)=>{if(f.op==='DNS'&&f.name==='ACTIVE')r.value.answer=bad});
  assert.equal(status,'MODEL_RECOVERED_FAILURE');
  assert.equal(state.state,'RESTORED');
  assert.deepEqual(pairs,phases);
 }
 for(const stage of ['BEFORE','AFTER']){
  const {state,status,pairs}=run((r,f)=>{if(f.op==='DNS'&&f.name===stage)r.value.answer='A'});
  assert.equal(status,'MODEL_HOLD');
  assert.notEqual(state.state,'RESTORED');
  assert.equal(pairs.length,stage==='BEFORE'?0:6);
 }
});

test('forward refusal rolls back exactly the known prefix, never the refused stage',()=>{
 for(let i=0;i<3;i++){
  const {state,status,pairs}=run((r,f)=>{if(f.op==='VALIDATE'&&f.name===phases[i])r.value='REJECTED'});
  assert.equal(status,'MODEL_RECOVERED_FAILURE');
  assert.equal(state.state,'RESTORED');
  assert.deepEqual(pairs,[...phases.slice(0,i),...phases.slice(6-i)]);
 }
});

test('a missing post-state proof, rejected inverse or lost permission stops all later simulated writes',()=>{
 for(let i=0;i<3;i++){
  const {status,pairs}=run((r,f)=>{if(f.op==='VALIDATE'&&f.name==='INVERSE '+phases[i])r.value='REJECTED'});
  assert.equal(status,'MODEL_HOLD');
  assert.deepEqual(pairs,phases.slice(0,i+1));
 }
 for(let i=3;i<6;i++){
  const {status,pairs}=run((r,f)=>{if(f.op==='VALIDATE'&&f.name===phases[i])r.value='REJECTED'});
  assert.equal(status,'MODEL_HOLD');
  assert.deepEqual(pairs,phases.slice(0,i));
 }
 for(const action of listenerGuards){
  const {status,trace}=run((r,f)=>{if(f.op==='GUARD'&&f.name===action)r.value.boot=hash('stale')});
  assert.equal(status,'MODEL_HOLD');
  assert.equal(trace.at(-1).name,action);
 }
});

test('loss of the model driver or an ambiguous reply at each write boundary leaves a durable hold',()=>{
 for(const [i,phase] of phases.entries()){
  for(const mode of ['lost','partial','readback']){
   const match=f=>f.op==='PAIR'&&f.name===phase;
   const {state,pairs}=run((r,f,trace)=>{
    if(mode==='partial'&&match(f))r.value='PARTIAL';
    if(mode==='readback'&&f.op==='READ'&&trace.filter(x=>x.op==='PAIR').at(-1)?.name===phase)
     r.value.exact=false;
   },f=>mode==='lost'&&match(f));
   assert.equal(state.state,'UNCERTAIN',phase+' '+mode);
   assert.deepEqual(pairs,phases.slice(0,i+1));
  }
 }
});

test('sibling or saved drift, replayed messages and malformed timing never reach cleanup',()=>{
 for(const field of ['saved','untouched','profile','gtm','running']) {
  const {state,status}=run((r,f)=>{if(f.op==='READ')r.value[field]=hash('drift')});
  assert.equal(status,'MODEL_HOLD');
  assert.notEqual(state.state,'RESTORED');
 }
 for(const op of ['VALIDATE','GUARD','WAIT','READ','DNS','PAIR']){
  const {status}=run((r,f)=>{if(f.op===op)r.sequence--});
  assert.equal(status,'MODEL_HOLD');
 }
 assert.equal(run((r,f)=>{if(f.op==='WAIT')r.value=0}).status,'MODEL_HOLD');
});

test('delayed GTM autosave may settle, but persistent or recurring drift blocks cleanup',()=>{
 for(const kind of ['delayed','persistent','recurring']){
  let reads=0;
  const {state,status,trace}=run((r,f,log)=>{
   if(f.op==='READ'&&f.name==='EMPTY'&&log.some(x=>x.op==='PAIR'&&x.name==='UNNETWORK')){
    reads++;
    if(kind==='persistent'||kind==='delayed'&&reads<=3||kind==='recurring'&&reads===3)r.value.gtm=hash('pending');
   }
  });
  if(kind==='delayed'){
   assert.equal(status,'MODEL_RESTORED');
   assert.equal(trace.filter(x=>x.op==='WAIT'&&x.name==='3').length,2);
  }else{
   assert.equal(status,'MODEL_HOLD');
   assert.equal(state.state,'AWAITING_CLEANUP');
  }
 }
});

test('an untrusted, late or substituted DNS observer cannot certify the service or release the lock',()=>{
 for(const name of ['BEFORE','ACTIVE','AFTER']){
  for(const invalid of [{client:binding.target},{elapsedMs:0},{elapsedMs:95001},{client:'unknown'},
    ...(name==='BEFORE'?[]:[{client:hash('new client')}])]){
   const {status,state}=run((r,f)=>{if(f.op==='DNS'&&f.name===name)Object.assign(r.value,invalid)});
   assert.equal(status,'MODEL_HOLD');
   assert.notEqual(state.state,'RESTORED');
  }
 }
});

test('failed confirmation persistence leaves the prepared intent pending across reducer instances',()=>{
 const {status,state,pairs}=run(()=>{},null,db=>db.exec(`
  CREATE TEMP TRIGGER stop_confirm BEFORE INSERT ON listener107_events
  WHEN json_extract(NEW.entry,'$.action')='CONFIRM'
  BEGIN SELECT RAISE(ABORT,'synthetic interruption'); END;
 `));
 assert.equal(status,'MODEL_HOLD');
 assert.equal(state.state,'UNCERTAIN');
 assert.equal(state.pending,'NETWORK');
 assert.deepEqual(pairs,['NETWORK']);
});

test('reverse readback must match the actual earlier digest even if the object projection was accepted',()=>{
 for(const [n,phase] of phases.entries()){
  if(n<3)continue;
  const {status,state,pairs}=run((r,f,trace)=>{
   if(f.op==='READ'&&trace.filter(x=>x.op==='PAIR').at(-1)?.name===phase)
    r.value.running=hash('unexpected state');
  });
  assert.equal(status,'MODEL_HOLD');
  assert.equal(state.state,'UNCERTAIN');
  assert.deepEqual(pairs,phases.slice(0,n+1));
 }
});
