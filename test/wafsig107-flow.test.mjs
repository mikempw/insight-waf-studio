// Synthetic admission in this test process only. No receipt files are
// created, no connection is opened, and all journal state is in memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
const hash=v=>createHash('sha256').update(v).digest('hex');
const source='dee85f410178deedb682a712d2ec701c31177bec';
const trial='ceeb7c34295c993285f9da8180f983522aa16a2f68b3a1903c4ccaa12a2ff9c9';
const scope='16694ce08021d0ec306cebde6b112320a3f33ec8b37e079e6ef5105091720d87';
function mockReport(slot){
 const started=slot*1000000,revision='3';
  const result={result:'OBSERVED',status:'RESTORED',scope,version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',
   family:'waf-signature',method:'tmsh-json-load',proposal:'e4d336eef243a5eed8b23736c1d746a11c6f67caec7e73dd99495c3a0221fb55',
   inverse:'2746f662a19d706d4ddaffe05e1b8c434e1251b31df896510413157710e10c49',signatureId:200104718,revision,
   installedVendor:true,selectedFieldsVerified:true,staging:false,blockingMode:'enabled',enforcementMode:'blocking',
   alarmAndBlockVerified:false,effectiveFlagsMatched:true,postStateInverse:'CLEAN',inverseOnly:true,reconciled:false,cleanup:true,disposableCopy:true,
   offlineRollbackVerified:false,policyContentVerified:false,serviceAttached:false,trafficVerified:false,
   productionApproved:false,deploymentEnabled:false};
 return JSON.stringify({version:'1.07',source,slot,grant:hash('synthetic grant '+slot),trial,
  started,guards:[5000,10000,40000,50000].map(n=>started+n),finished:started+60000,
  grantClosed:true,managementRestored:true,baselineMatched:true,result});
}
const reports=[mockReport(1),mockReport(2)];
const target=hash('target'),actor=hash('operator'),boot=hash('boot'),saved=hash('saved');
const snapshot=id=>'17.5.1.6 0.0.25 nominal Standalone '+[id,'ltm','net'].map(hash).join(' ');
const policy=hash('export');
const initial=snapshot('empty'),attached=snapshot('service');
let revision='3';
const inventory=held=>Buffer.from('STUDIO107 wafsig asm,ltm '+(held?'IMPORTED '+revision+' '+policy:'ABSENT '+revision)+' COMPLETE\n').toString('base64');

test('in-memory signature pair exercises wizard, MCP, journal, rollback and probe failure without transport',async()=>{
 const db=new DatabaseSync(':memory:');
 const events=[],probes=[];
 let unavailable=false,healthy=true,guestCalls=0;
 const mock={
  receipt(url){
   const m=/\/evidence\/waf-107-signature-([12])\.json$/.exec(url.href);
   if(!m)return;
   if(unavailable)throw Error('Missing signature pair');
   return reports[Number(m[1])-1];
  },
  openGuest(args,body){
   assert.deepEqual(args,['SYNTHETIC']);
   const action=/\naction=(inspect|review|deploy|rollback)\n/.exec(body)?.[1];
   assert.ok(action);
   assert.ok(body.includes('tmsh -q load asm policy /Common/qa_guard file "$tmp"'));
   assert.equal(hash(Buffer.from(body.match(/\npayload=([a-zA-Z0-9+/=]+)\n/)[1],'base64')),'e4d336eef243a5eed8b23736c1d746a11c6f67caec7e73dd99495c3a0221fb55');
   assert.doesNotMatch(body,/commit_priority|modify sys provision|delete security bot-defense|load sys config|load asm policy .*overwrite/);
   if(action==='rollback')assert.ok(body.includes('identity='+policy));
   if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:body}).status,0);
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
    if(verb==='APPLY'){send('APPLIED '+attached);send(inventory(true));send('REVERSIBLE')}
    else{
     const message={CLOSE:'CLOSED',RETAIN:'RETAINED',RESTORE:'DETACHED',CONFIRM:'RESTORED'}[verb];
     assert.ok(message);send(message);
    }
   });
   c.stdin.once('end',()=>{c.stdout.end();c.emit('close',0)});
   return c;
  }
 };
 globalThis.__wafSignatureMock=mock;
 const hooks=registerHooks({
  resolve(name,ctx,next){
   if(ctx.parentURL?.endsWith('/lib/plan-mcp.mjs')&&name==='./plan-runtime.mjs')
    return {shortCircuit:true,url:'data:text/javascript,export const openGuest=globalThis.__wafSignatureMock.openGuest'};
   if(ctx.parentURL?.endsWith('/lib/wafsig107-qualification.mjs')&&name==='node:fs'){
    const src="import {readFileSync as read} from 'node:fs'; const mock=globalThis.__wafSignatureMock; export const readFileSync=(url,...args)=>mock.receipt(url)??read(url,...args);";
    return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(src)};
   }
   return next(name,ctx);
  },
  load(url,ctx,next){
   const result=next(url,ctx);
   if(url.endsWith('/public/ve-scope107.mjs'))return {...result,
    source:String(result.source).replace('pairedWafSignature107=false','pairedWafSignature107=true')};
   if(url.endsWith('/lib/wafsig107-qualification.mjs'))return {...result,
    source:String(result.source).replace(/const pins=\[[^\]]*\];/,'const pins='+JSON.stringify(reports.map(hash))+';')};
   return result;
  }
 });
 try{
  const {callPlan}=await import('../lib/plan-mcp.mjs');
  const {ve107Form,ve107Proposal}=await import('../public/ve-scope107.mjs');
  const {prepare}=await import('../public/change-wizard.mjs');
  const {pairedWafSignatureGroup107}=await import('../scripts/paired-groups107.mjs');
  assert.equal(pairedWafSignatureGroup107().status,'VERIFIED');
  const form=ve107Form('asm','Signature settings'),{change,undo}=form;
  assert.equal(ve107Proposal(form.rows),form);
  assert.equal(ve107Proposal(form.rows.map(r=>({...r,value:'/Common/other'}))),null);
  const draft=prepare(form.rows,new Map([['asm','nominal'],['ltm','nominal']]));
  assert.deepEqual(draft.holds,[]);
  assert.equal(draft.changes[0].preview,form.preview);
  assert.equal(draft.changes[0].command,null);
  assert.equal(draft.changes[0].rollbackPreview,'delete asm policy /Common/qa_guard');
  const host={actor,target,guest:['SYNTHETIC'],db,confirm(){},probe:async phase=>{probes.push(phase);return healthy||phase!=='after'}};
  const run=(op,args)=>callPlan(op,args,host);
  revision='999999';await assert.rejects(run('review',{change}));revision='3';
  const review=await run('review',{change});
  assert.equal(review.status,'REVIEWED');
  assert.equal(review.undo,undo);
  assert.equal(review.decision,'REVIEW');
  assert.equal(review.risks[0].code,'SEPARATE_INVERSE');
  const receipt=review.receipt;
  const active=await run('deploy',{receipt});
  assert.deepEqual(active,{status:'RETAINED',receipt,change,undo});
  const record=JSON.parse(db.prepare('SELECT plan FROM changes WHERE id=?').get(receipt).plan);
  assert.equal(record.signatureRevision,'3');assert.equal(record.signatureIdentity,policy);assert.equal(record.signatureScope,scope);
  unavailable=true;
  assert.equal(pairedWafSignatureGroup107().status,'HOLD');
  const before=guestCalls;
  await assert.rejects(run('review',{change}));
  assert.equal(guestCalls,before);
  assert.deepEqual(await run('status',{}),active);
  assert.deepEqual(await run('rollback',{receipt}),{status:'RESTORED'});
  assert.deepEqual(events,['CLOSE','APPLY','RETAIN','RESTORE','CONFIRM']);
  assert.deepEqual(probes,['before','before','after','before']);
  events.length=0;
  unavailable=false;
  const next=await run('review',{change});
  healthy=false;
  assert.deepEqual(await run('deploy',{receipt:next.receipt}),{status:'RECOVERED_FAILURE',reason:'SERVICE'});
  assert.deepEqual(events,['CLOSE','APPLY','RESTORE','CONFIRM']);
  assert.deepEqual(await run('status',{}),{status:'AVAILABLE'});
 }finally{hooks.deregister();delete globalThis.__wafSignatureMock;db.close()}
});
