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
const source='a2bd867d359967b317cff501d85378e55969c220';
const trial='7310760ff8f427d13d6d020b7ce429a37cf4de6c2d41ce1ca26dd5809afe84b9';
const scope='b941180b897ad981f1ef8ecc3121f06bd10215c6273e8fe490e5fe2ed44f1004';
function mockReport(slot){
 const started=(3-slot)*1000000;
  const result={result:'OBSERVED',status:'RESTORED',scope,version:'17.5.1.6',build:'0.0.25',modules:'apm,ltm',
   family:'ldap-copy',method:'tmsh-merge',template:'b35e398a099b1ddb3bc44e65ccd6a9cbfb82a55bdec3326e238125e0e9307a90',
   inverse:'634e4aa3d927a9c14a54db5de7266aa47c972219e80d9c5f44f15ae4a3605071',postStateInverse:'CLEAN',
   missingBind:'REJECTED 01071176:3',encryptedMarkerObserved:true,cleanup:true,disposableCopy:true,
   applianceLoggingVerified:false,authenticationVerified:false,offlineRollbackVerified:false,
   serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 return JSON.stringify({version:'1.07',source,slot,grant:hash('synthetic grant '+slot),trial,
  started,guards:[5000,10000,40000,55000].map(n=>started+n),finished:started+60000,
  grantClosed:true,managementRestored:true,baselineMatched:true,result});
}
const reports=[mockReport(1),mockReport(2)];
const target=hash('target'),actor=hash('operator'),boot=hash('boot'),saved=hash('saved');
const snapshot=id=>'17.5.1.6 0.0.25 nominal Standalone '+[id,'ltm','net'].map(hash).join(' ');
const policy=hash('export');
const initial=snapshot('empty'),attached=snapshot('service');

const inventory=held=>Buffer.from('STUDIO107 ldap apm,ltm '+(held?'PRESENT '+policy:'ABSENT')+' COMPLETE\n').toString('base64');

test('synthetic LDAP pair exercises wizard, MCP, journal, rollback and probe failure without transport',async()=>{
 const db=new DatabaseSync(':memory:');
 const events=[],probes=[];
 let unavailable=false,healthy=true,guestCalls=0;
 const mock={
  receipt(url){
   const m=/\/evidence\/ldap-107-([12])\.json$/.exec(url.href);
   if(!m)return;
   if(unavailable)throw Error('Missing LDAP pair');
   return reports[Number(m[1])-1];
  },
  openGuest(args,body){
   assert.deepEqual(args,['SYNTHETIC']);
   const action=/\naction=(inspect|review|deploy|rollback)\n/.exec(body)?.[1];
   assert.ok(action);
   assert.doesNotMatch(body,/commit_priority|modify sys provision|ldapsearch|ldapwhoami|save sys config/);
   assert.equal(body.includes('NamedTemporaryFile'),['deploy','review'].includes(action));
   assert.equal(body.includes('invoke(False)'),action==='deploy');
   if(action==='review'||action==='deploy'){
    const helper=body.slice(body.indexOf('# Guest-only.'),body.indexOf('sys.exit(min(trace.tb_lineno,119))')+'sys.exit(min(trace.tb_lineno,119))'.length).replaceAll("'\\''","'");
    assert.ok(helper.startsWith('# Guest-only.'));
    const syntax=spawnSync(process.platform==='win32'?'python':'python3',['-I','-S','-B','-c',"import sys;compile(sys.stdin.read(),'<review>','exec')"],{input:helper,encoding:'utf8'});
    assert.equal(syntax.status,0,syntax.stderr);
    assert.ok(helper.includes('need(not os.path.lexists(path))'));
    assert.equal(helper.includes('print("COMMITTED"'),action==='deploy');
   }
   if(action==='rollback')assert.ok(body.includes('identity='+policy));
   const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
   const result=spawnSync(bash,['--noprofile','--norc','-n'],{input:body,encoding:'utf8'});
   assert.equal(result.status,0,result.stderr);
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
 globalThis.__ldapMock=mock;
 const hooks=registerHooks({
  resolve(name,ctx,next){
   if(ctx.parentURL?.endsWith('/lib/plan-mcp.mjs')&&name==='./plan-runtime.mjs')
    return {shortCircuit:true,url:'data:text/javascript,export const openGuest=globalThis.__ldapMock.openGuest'};
   if(ctx.parentURL?.endsWith('/lib/ldap107-qualification.mjs')&&name==='node:fs'){
    const src="import {readFileSync as read} from 'node:fs'; const mock=globalThis.__ldapMock; export const readFileSync=(url,...args)=>mock.receipt(url)??read(url,...args);";
    return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(src)};
   }
   return next(name,ctx);
  },
  load(url,ctx,next){
   const result=next(url,ctx);
   if(url.endsWith('/public/ve-scope107.mjs'))return {...result,
    source:String(result.source).replace('pairedLdap107=false','pairedLdap107=true')};
   if(url.endsWith('/lib/ldap107-qualification.mjs'))return {...result,
    source:String(result.source).replace(/const pins=\[[^\]]*\];/,'const pins='+JSON.stringify(reports.map(hash))+';')};
   return result;
  }
 });
 try{
  const {callPlan}=await import('../lib/plan-mcp.mjs');
  const {ve107Form,ve107Proposal}=await import('../public/ve-scope107.mjs');
  const {prepare}=await import('../public/change-wizard.mjs');
  const form=ve107Form('apm','AAA server'),{change,undo}=form;
  assert.equal(ve107Proposal(form.rows),form);
  assert.equal(ve107Proposal(form.rows.map(r=>({...r,value:'/Common/other'}))),null);
  const draft=prepare(form.rows,new Map([['apm','nominal'],['ltm','nominal']]));
  assert.deepEqual(draft.holds,[]);
  assert.equal(draft.changes[0].preview,form.preview);
  assert.equal(draft.changes[0].command,null);
  assert.equal(draft.changes[0].rollbackPreview,'delete apm aaa ldap /Common/qa_ldap');
  const host={actor,target,guest:['SYNTHETIC'],db,confirm(){},probe:async phase=>{probes.push(phase);return healthy||phase!=='after'}};
  const run=(op,args)=>callPlan(op,args,host);
  assert.equal(prepare(form.rows,new Map([['asm','nominal'],['ltm','nominal']])).holds.length,1);
  assert.equal(prepare(form.rows,new Map([['apm','nominal'],['ltm','nominal'],['asm','nominal']])).holds.length,1);
  assert.deepEqual(draft.changes[0].adapter.reviewDependencies,['apm','ltm']);
  assert.doesNotMatch(JSON.stringify(draft),/password|@EPHEMERAL@|\$M\$|studio-apm107-ldap/);
  const prior=reports[0];reports[0]=reports[1];
  await assert.rejects(run('review',{change}));reports[0]=prior;
  await assert.rejects(run('review',{change,password:'forbidden'}));
  assert.equal(guestCalls,0);
  const review=await run('review',{change});
  assert.equal(review.status,'REVIEWED');
  assert.equal(review.undo,undo);
  assert.equal(review.decision,'REVIEW');
  assert.equal(review.risks[0].code,'SEPARATE_INVERSE');
  const receipt=review.receipt;
  const active=await run('deploy',{receipt});
  assert.deepEqual(active,{status:'RETAINED',receipt,change,undo});
  const record=JSON.parse(db.prepare('SELECT plan FROM changes WHERE id=?').get(receipt).plan);
  assert.equal(record.ldapIdentity,policy);assert.equal(record.ldapScope,scope);
  assert.doesNotMatch(JSON.stringify(record),/admin-dn|password|@EPHEMERAL@|\$M\$|forbidden/);
  unavailable=true;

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
 }finally{hooks.deregister();delete globalThis.__ldapMock;db.close()}
});
