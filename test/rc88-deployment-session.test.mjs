import test from 'node:test';
import assert from 'node:assert/strict';
import {deploymentSession} from '../lib/rc88-deployment-session.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

const digest=n=>String(n).repeat(64);
const plan=Object.freeze({requestId:'case1',author:'operator',target:'fixture',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:3,baseline:digest(1),expected:digest(2),
 profile:digest(3),postProfile:digest(4),proposal:digest(5),inverse:digest(6),servicePlan:digest(7),adapter:digest(8)});
const epoch=digest(9),scope=readinessScope(plan);
function setup(wrap=r=>r){
 const calls=[];
 let changed=false;
 const transport={
  call(name,args){
   const {op,session}=args;
   calls.push(args);
   assert.equal(name,'bigip_deployment_pool_'+op);
   assert.equal(this,transport);
   assert.ok(Object.isFrozen(args));
   assert.match(session,/^[0-9a-f]{64}$/);
   assert.equal(session,calls[0].session);
   const common={op,scope,epoch,session,target:plan.target,adapter:plan.adapter,requestId:plan.requestId,seq:calls.length};
   const {version,build,ha,probeCount,servicePlan}=plan;
   let extra={},result;
   if(op==='inspect'){
    result={ready:true,active:true,settled:true,license:'VERIFIED',version,build,ha,
     profile:changed?plan.postProfile:plan.profile,running:changed?plan.expected:plan.baseline};
   }else if(op==='probe'){
    extra={phase:args.phase,servicePlan,required:probeCount};
    result={status:'PASS',passed:probeCount,failedAttempts:0};
   }else{
    assert.equal(op,changed?'inverse':'apply');
    extra=changed?{expected:plan.expected,change:plan.inverse}:{expected:plan.baseline,change:plan.proposal};
    changed=!changed;
    result={status:'CONFIRMED'};
   }
   assert.deepEqual(args,{...common,...extra});
   return wrap({...args,...result,exclusive:true});
  }
 };
 return {s:deploymentSession({...plan},transport,epoch),calls};
}
async function ready(s){
 assert.equal(await s.inspect(),plan.baseline);
 assert.equal(await s.probe('baseline'),true);
 assert.equal(await s.inspect(),plan.baseline);
}
async function recover(s){
 assert.equal(await s.inspect(),plan.expected);
 assert.equal(await s.inverse(),true);
 await assert.rejects(s.inverse());
 assert.equal(await s.inspect(),plan.baseline);
 assert.equal(await s.probe('restored'),true);
 assert.equal(await s.inspect(),plan.baseline);
 await assert.rejects(s.inspect());
}
test('single scoped dispatch, healthy commit and close consume the capability',async()=>{
 const {s,calls}=setup(async r=>r);
 assert.ok(Object.isFrozen(s));
 assert.equal(s.scope,scope);
 assert.equal(s.epoch,epoch);
 await ready(s);
 assert.equal(await s.apply(),true);
 assert.equal(await s.inspect(),plan.expected);
 assert.equal(await s.probe('changed'),true);
 assert.equal(await s.inspect(),plan.expected);
 s.close();s.close();
 for(const op of ['inspect','probe','apply','inverse'])await assert.rejects(s[op]());
 assert.deepEqual(calls.map(a=>a.phase||a.op),['inspect','baseline','inspect','apply','inspect','changed','inspect']);
});
test('only the pinned plan and exact request shape enter dispatch',async()=>{
 for(const patch of [{ha:'Active'},{operation:'ltm.pool.create'},{command:'raw'},{expected:plan.baseline}]){
  assert.throws(()=>deploymentSession({...plan,...patch},{call(){}},epoch));
 }
 for(const value of [0,'',[],epoch+'0','X'.repeat(64)])assert.throws(()=>deploymentSession(plan,{call(){}},value));
 const {s,calls}=setup();
 for(const f of [s.apply,s.inverse,()=>s.inspect({}),()=>s.probe('baseline')])await assert.rejects(f());
 assert.equal(calls.length,0);
 await s.inspect();
 await assert.rejects(s.probe('changed'));
 await assert.rejects(s.probe('baseline','extra'));
 await s.probe('baseline');
 await assert.rejects(s.apply());
 await s.inspect();
 await assert.rejects(s.apply('command'));
 await s.apply();
 await assert.rejects(s.apply());
 await assert.rejects(s.inverse());
 await s.inspect();
 await s.probe('changed');
 await assert.rejects(s.inverse());
 await recover(s);
 assert.equal(calls.filter(a=>a.op==='apply').length,1);
});
test('exact inspection rejects partial, stale, unlicensed or misleading evidence without invoking accessors',async()=>{
 const old=[];
 await setup(r=>{old.push(r);return r}).s.inspect();
 let touched=false;
 for(const patch of [{scope:'x'},{epoch:'x'},{seq:2},{requestId:'other'},{adapter:digest(6)},{exclusive:1},
  {target:'other'},{version:'other'},{build:'other'},{ha:'Active'},{license:'UNKNOWN'},{license:true},
  {ready:false},{active:0},{settled:false},{profile:plan.postProfile},{running:plan.proposal},{error:null},
  {op:'probe'},old[0],r=>{delete r.license;return r},r=>new Proxy(r,{}),
  r=>Object.defineProperty(r,'then',{get(){touched=true}}),r=>Object.defineProperty(r,'ready',{get(){touched=true}})]){
  const {s,calls}=setup(r=>typeof patch==='function'?patch(r):Object.assign(r,patch));
  await assert.rejects(s.inspect());
  await assert.rejects(s.apply());
  assert.equal(calls.length,1);
 }
 assert.equal(touched,false);
});
test('failed service checks prevent apply or allow a single compensating inverse after fresh inspection',async()=>{
 for(const patch of [{passed:2},{required:2},{failedAttempts:1},{status:'FAIL'},{phase:'other'},
  {servicePlan:digest(2)},{passed:'3'},{exclusive:false}]){
  const fail=phase=>setup(r=>r.phase===phase?{...r,...patch}:r).s;
  const blocked=fail('baseline');
  await blocked.inspect();
  await assert.rejects(blocked.probe('baseline'));
  await assert.rejects(blocked.apply());
  const s=fail('changed');
  await ready(s);
  await s.apply();
  await s.inspect();
  await assert.rejects(s.probe('changed'));
  await assert.rejects(s.probe('changed'));
  await assert.rejects(s.inverse());
  await recover(s);
 }
});
test('lost or mismatched acknowledgements can never confirm or repeat an edit',async()=>{
 for(const op of ['apply','inverse'])for(const patch of [
  {status:'PASS'},{change:plan.adapter},{expected:plan.adapter},{epoch:digest(1)},{exclusive:false},
  {status:'CONFIRMED',error:'masked'},null]){
  const {s,calls}=setup(r=>{
   if(r.op!==op)return r;
   if(!patch)throw Error('sensitive transport failure');
   return {...r,...patch};
  });
  await ready(s);
  if(op==='inverse'){await s.apply();await s.inspect();await s.probe('changed');await s.inspect()}
  await assert.rejects(s[op](),/^Error: Scoped deployment MCP request failed$/);
  await assert.rejects(s[op]());
  if(op==='apply')await recover(s);
  else{
   assert.equal(await s.inspect(),plan.baseline);
   await s.probe('restored');
   await s.inspect();
   await assert.rejects(s.inverse());
  }
  assert.equal(calls.filter(a=>a.op===op).length,1);
 }
});
test('deadlines and overlapping requests cannot reopen an uncertain write',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 let resolve;
 const {s,calls}=setup(r=>r.op==='apply'?new Promise(done=>{resolve=()=>done(r)}):r);
 await ready(s);
 const pending=s.apply();
 await assert.rejects(s.inspect());
 await assert.rejects(s.apply());
 t.mock.timers.tick(120000);
 await assert.rejects(pending);
 resolve();
 await assert.rejects(s.inspect());
 await assert.rejects(s.inverse());
 assert.equal(calls.length,4);
});
test('closing during a read rejects even a valid late reply',async()=>{
 let release;
 const {s}=setup(r=>new Promise(done=>{release=()=>done(r)}));
 const read=s.inspect();
 s.close();
 release();
 await assert.rejects(read);
 await assert.rejects(s.probe('baseline'));
});
test('expired baseline cannot dispatch and an old inspection cannot prime compensation',async t=>{
 let now=0;
 t.mock.method(performance,'now',()=>now);
 const stale=setup();
 await ready(stale.s);
 now+=30000;
 await assert.rejects(stale.s.apply());
 assert.equal(stale.calls.length,3);
 const {s}=setup();
 await ready(s);
 await s.apply();
 await s.inspect();
 await s.probe('changed');
 await s.inspect();
 now+=30000;
 await assert.rejects(s.inverse());
 await recover(s);
});
test('late changed probe cannot authorize success or block recovery under the same fence',async t=>{
 t.mock.timers.enable({apis:['setTimeout']});
 let release;
 const {s}=setup(r=>r.phase==='changed'?new Promise(done=>{release=()=>done(r)}):r);
 await ready(s);
 await s.apply();
 await s.inspect();
 const pending=s.probe('changed');
 t.mock.timers.tick(30000);
 await assert.rejects(pending);
 release();
 await assert.rejects(s.probe('changed'));
 await recover(s);
});
