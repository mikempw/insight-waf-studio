// Synthetic admission in this test process only. No receipt files are
// created, no connection is opened, and all journal state is in memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {DatabaseSync} from 'node:sqlite';
import {splitWaf107} from './waf107-split.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const revision='e5189c958f156a48334e297f621ffb728bfa0e9f';
const trial='5143c794368b41966f92934b1314eedfba4e27963fc55b6e161045787e802e15';
const scope='f71b6063a36853f8d291d7fe66365d4c805321da5e29799caa1a687514e6a6f3';
const {detached,service,version,build,modules}=splitWaf107();
function mockReport(slot){
 const started=slot*1000000;
 return JSON.stringify({version:'1.07',source:revision,slot,grant:hash('mock grant '+slot),trial,
  started,guards:[1,2,3,4,5,6].map(n=>started+5000*n),finished:started+40000,
  grantClosed:true,managementRestored:true,baselineMatched:true,result:{
   result:'OBSERVED',status:'RESTORED',scope,version,build,modules,
   fixedGraphRollbackVerified:true,selectedFieldsVerified:true,
   policy:hash(detached.change),proposal:hash(service.change),inverse:hash(service.rollback),remove:hash(detached.rollback),
   enforcementModes:['transparent','transparent','transparent'],policyUnchanged:true,postStateInverses:['CLEAN','CLEAN'],
   reconciled:false,cleanup:true,disposableCopy:true,strictService:'REVIEW',offlineRollbackVerified:false,
   trafficVerified:false,productionApproved:false,deploymentEnabled:false}});
}
const reports=[mockReport(1),mockReport(2)];
const target=hash('target'),actor=hash('operator'),boot=hash('boot'),saved=hash('saved');
const snapshot=id=>'17.5.1.6 0.0.25 nominal Standalone '+[id,'ltm','net'].map(hash).join(' ');
const parent=hash('parent'),policy=hash('export');
const initial=snapshot('empty'),attached=snapshot('service');
const inventory=held=>Buffer.from('STUDIO107 wafgraph asm,ltm '+(held?'ATTACHED '+parent+' '+policy:'ABSENT')+' COMPLETE\n').toString('base64');

test('in-memory projected pair exercises wizard, MCP, journal, rollback and probe failure without transport',async()=>{
 const db=new DatabaseSync(':memory:');
 const events=[],probes=[];
 let unavailable=false,healthy=true,guestCalls=0;
 const mock={
  receipt(url){
   const m=/\/evidence\/waf-107-projected-([12])\.json$/.exec(url.href);
   if(!m)return;
   if(unavailable)throw Error('Missing projected pair');
   return reports[Number(m[1])-1];
  },
  openGuest(args,body){
   assert.deepEqual(args,['SYNTHETIC']);
   const action=/\naction=(inspect|review|deploy|rollback)\n/.exec(body)?.[1];
   assert.ok(action);
   assert.ok(body.includes('list ltm pool /Common/qa_pool; list ltm pool /Common/qa_pool load-balancing-mode'));
   assert.ok(body.includes('service_payload='+Buffer.from(service.change).toString('base64')));
   if(action==='rollback'){
    assert.ok(body.includes('parent_root='+parent));
    assert.ok(body.includes('identity='+policy));
   }
   guestCalls++;
   const c=new EventEmitter();
   c.stdin=new PassThrough();c.stdout=new PassThrough();
   const send=line=>c.stdout.write(line+'\n');
   const restoring=action==='rollback';
   send('PTY '+(restoring?attached:initial));
   send('INFO '+boot+' '+saved);
   send(inventory(restoring));
   send(action==='inspect'?'CLOSED':'READY');
   c.stdin.on('data',data=>{
    const verb=data.toString().trim();
    events.push(verb);
    if(verb==='APPLY')send('ATTACH_READY');
    else if(verb==='ATTACH'){send('APPLIED '+attached);send(inventory(true));send('REVERSIBLE')}
    else{
     const message={CLOSE:'CLOSED',RETAIN:'RETAINED',RESTORE:'DETACHED',CONFIRM:'RESTORED'}[verb];
     assert.ok(message);send(message);
    }
   });
   c.stdin.once('end',()=>{c.stdout.end();c.emit('close',0)});
   return c;
  }
 };
 globalThis.__wafGraphMock=mock;
 const hooks=registerHooks({
  resolve(name,ctx,next){
   if(ctx.parentURL?.endsWith('/lib/plan-mcp.mjs')&&name==='./plan-runtime.mjs')
    return {shortCircuit:true,url:'data:text/javascript,export const openGuest=globalThis.__wafGraphMock.openGuest'};
   if(ctx.parentURL?.endsWith('/lib/wafgraph107-qualification.mjs')&&name==='node:fs'){
    const src="import {readFileSync as read} from 'node:fs'; const mock=globalThis.__wafGraphMock; export const readFileSync=(url,...args)=>mock.receipt(url)??read(url,...args);";
    return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(src)};
   }
   return next(name,ctx);
  },
  load(url,ctx,next){
   const result=next(url,ctx);
   if(url.endsWith('/public/ve-scope107.mjs'))return {...result,
    source:String(result.source).replace('pairedWafGraph107=false','pairedWafGraph107=true')};
   if(url.endsWith('/lib/wafgraph107-qualification.mjs'))return {...result,
    source:String(result.source).replace(/const pins=\[[^\]]*\];/,'const pins='+JSON.stringify(reports.map(hash))+';')};
   return result;
  }
 });
 try{
  const {callPlan}=await import('../lib/plan-mcp.mjs');
  const {ve107Form,ve107Proposal}=await import('../public/ve-scope107.mjs');
  const {prepare}=await import('../public/change-wizard.mjs');
  const {pairedWafGraphGroup107}=await import('../scripts/paired-groups107.mjs');
  assert.equal(pairedWafGraphGroup107().status,'VERIFIED');
  const form=ve107Form('asm','Policy attachment'),{change,undo}=form;
  assert.equal(ve107Proposal(form.rows),form);
  assert.equal(ve107Proposal(form.rows.map(r=>({...r,value:'/Common/other'}))),null);
  const draft=prepare(form.rows,new Map([['asm','nominal'],['ltm','nominal']]));
  assert.deepEqual(draft.holds,[]);
  assert.equal(draft.changes[0].preview,form.preview);
  assert.equal(draft.changes[0].command,null);
  assert.equal(draft.changes[0].rollbackPreview,service.rollback+'\n'+detached.rollback);
  const host={actor,target,guest:['SYNTHETIC'],db,confirm(){},probe:async phase=>{probes.push(phase);return healthy||phase!=='after'}};
  const run=(op,args)=>callPlan(op,args,host);
  const review=await run('review',{change});
  assert.equal(review.status,'REVIEWED');
  assert.equal(review.undo,undo);
  assert.equal(review.decision,'REVIEW');
  assert.equal(review.risks[0].code,'SEPARATE_INVERSE');
  const receipt=review.receipt;
  const active=await run('deploy',{receipt});
  assert.deepEqual(active,{status:'RETAINED',receipt,change,undo});
  const record=JSON.parse(db.prepare('SELECT plan FROM changes WHERE id=?').get(receipt).plan);
  assert.equal(record.graphParent,parent);assert.equal(record.graphIdentity,policy);assert.equal(record.graphScope,scope);
  unavailable=true;
  assert.equal(pairedWafGraphGroup107().status,'HOLD');
  const before=guestCalls;
  await assert.rejects(run('review',{change}));
  assert.equal(guestCalls,before);
  assert.deepEqual(await run('status',{}),active);
  assert.deepEqual(await run('rollback',{receipt}),{status:'RESTORED'});
  assert.deepEqual(events,['CLOSE','APPLY','ATTACH','RETAIN','RESTORE','CONFIRM']);
  assert.deepEqual(probes,['before','before','after','before']);
  events.length=0;
  unavailable=false;
  const next=await run('review',{change});
  healthy=false;
  assert.deepEqual(await run('deploy',{receipt:next.receipt}),{status:'RECOVERED_FAILURE',reason:'SERVICE'});
  assert.deepEqual(events,['CLOSE','APPLY','ATTACH','RESTORE','CONFIRM']);
  assert.deepEqual(await run('status',{}),{status:'AVAILABLE'});
 }finally{hooks.deregister();delete globalThis.__wafGraphMock;db.close()}
});
