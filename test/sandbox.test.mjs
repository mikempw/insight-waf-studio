import ready from './readiness.cjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {bridge,controller} from '../sandbox.mjs';

function fixture(writes=true){
  const sent=[],session={id:'abc12345',state:'ready',records:1,capture_gaps:0,cleanup_verified:true,seconds_left:120};
  const status={session,mode:'live',busy:false,production_applied:false,recovery_required:false,operation:{state:'complete'}};
  const snapshot={'/mgmt/tm/asm/policies/apolicy':'a'.repeat(64)};
  const b=bridge(async(path,body)=>{
    if(path==='/api/status')return status;
    if(path==='/api/snapshots')return snapshot;
    assert.equal(path,'/api/test');sent.push(body);return {queued:true};
  },writes);
  return {b,sent,status,session,snapshot,action:(op,body={},user='one')=>b.action(op,body,user,()=>true)};
}
test('sandbox origin and action restrictions',async()=>{
  assert.equal(controller({}),null);
  assert.throws(()=>controller({REPLAY_CONTROLLER:'http://bad'}));
  const {action,sent}=fixture(false);
  assert.equal((await action('status')).writes,false);
  for(const op of ['review','start','capture','test','cancel','setup','ingest','recover'])await assert.rejects(action(op,{mode:'blocking'}));
  assert.equal(sent.length,0);
});
test('single-use review is session-bound, rechecked and limited to a mode patch',async()=>{
  const {action,sent,session}=fixture();
  const {ticket}=await action('review',{mode:'blocking'});
  const req={confirm:session.id,ticket,proposal:{untrusted:true},mode:'transparent'};
  await assert.rejects(action('test',req,'other'));
  await action('test',req);
  await assert.rejects(action('test',req));
  assert.equal(sent.length,1);
  assert.deepEqual(sent[0].proposal.operations,[{op:'patch',path:'/mgmt/tm/asm/policies/apolicy',expected_hash:'a'.repeat(64),body:{enforcementMode:'blocking'}}]);
});
test('reject stale, busy, expired, unverified, incomplete and recovery-required sandbox sessions',async()=>{
  for(const change of [x=>x.session.id='other-session',x=>x.status.busy=true,x=>x.session.seconds_left=1,x=>x.session.cleanup_verified=false,x=>x.session.capture_gaps=1,x=>x.status.recovery_required=true,x=>x.snapshot['/mgmt/tm/asm/policies/apolicy']='b'.repeat(64),x=>x.b.logout('one')]){
    const x=fixture();const {ticket,session}=await x.action('review',{mode:'transparent'});
    change(x);await assert.rejects(x.action('test',{ticket,confirm:session}));assert.equal(x.sent.length,0);
  }
});
test('sandbox status drops untrusted private fields and requires evidence before showing PASS',async()=>{
  const {session,action}=fixture();
  const good={valid:true,status:200,backend:'secret'};
  session.report={verdict:'PASS',production_applied:false,cases:[{lanes:{baseline:good,candidate:good}}]};
  assert.equal((await action('status')).verdict,'INCONCLUSIVE');
  session.report.sandbox_restored=true;
  const result=await action('status');
  assert.equal(result.verdict,'PASS');assert(!JSON.stringify(result).includes('secret'));
  session.report.cases=[];assert.equal((await action('status')).verdict,'INCONCLUSIVE');
});

import {readFileSync} from 'node:fs';
import {sha,workspaceRecord} from '../fleet.mjs';

function guided(enabled=true){
  const raw=readFileSync('samples/portal.json','utf8'),original=sha(raw);
  const g={ip:'192.0.2.8',port:443,source:'/Common/source',sandbox:'/Common/isolated',ve:'lab.test',
    routes:['shop.test|/orders'],sample:5,scope:'1'.repeat(64)};
  const report=ready();
  const status={mode:'live',production_applied:false,guided:g,busy:false,recovery_required:false,operation:{state:'complete'}};
  const sent=[];
  const b=bridge(async(path,body)=>{
    if(path==='/api/status')return status;
    if(path==='/api/guided-preflight')return report;
    sent.push({path,body});return {queued:true};
  },false,'controller',enabled);
  const act=(op,data={},owner='one')=>b.action('guided-'+op,{original,...data},owner,()=>true,
    (key,ip)=>key===original&&ip==='192.0.2.8'?{original,ip,policy:'source'}:null);
  const params={route:g.routes[0],sample_percent:1,capture_seconds:30,max_records:20,raw};
  const start=async()=>{
    const {ticket}=await act('review',params);
    await act('start',{...params,ticket,confirm:g.source});
    const session=status.session={guided:sent[0].body,state:'ready',id:'2'.repeat(32),cleanup_verified:true,
      records:1,capture_gaps:0,seconds_left:120};
    return {session,id:session.id,run:{session:session.id,confirm:session.id.slice(-8),raw}};
  };
  return {g,b,act,params,status,start,sent,report};
}
test('guided capture requires both opt-ins, device proof, bounded scope and a fresh reviewed ticket',async()=>{
  await assert.rejects(guided(false).act('status'));
  const {g,act,params,sent,status}=guided();
  delete status.guided;await assert.rejects(act('status'));status.guided=g;
  for(const change of [{original:'0'.repeat(64)},{sample_percent:6},{max_records:0},{capture_seconds:301},
    {route:'shop.test|/private'},{raw:'{"policy":{"name":"invalid"}}'}]){
    await assert.rejects(act('review',{...params,...change}));
  }
  const {ticket}=await act('review',params);
  const data={...params,ticket,confirm:g.source};
  await assert.rejects(act('start',data,'other'));
  await assert.rejects(act('start',{...data,max_records:2}));
  await assert.rejects(act('start',data));
  const r=await act('review',params);
  g.scope='d'.repeat(64);
  await assert.rejects(act('start',{...data,ticket:r.ticket}));
  assert.equal(sent.length,0);
});
test('guided replay binds both revisions and session, rejects gaps and exposes redacted results',async()=>{
  const {act,start,sent,params,status}=guided();
  const {run,session,id}=await start();
  assert.equal(sent[0].path,'/api/guided-start');
  assert.equal(sent[0].body.candidate_hash,workspaceRecord(params.raw).hash);
  assert(!('raw' in sent[0].body));
  for(const change of [{session:'a'.repeat(32)},{confirm:'wrong'},{original:'f'.repeat(64)},
    {raw:params.raw.replace('customer-portal','other')}])await assert.rejects(act('run',{...run,...change}));
  for(const flags of [{capture_gaps:1},{cleanup_verified:false},{seconds_left:2},{records:0}]){
    const previous={...session};Object.assign(session,flags);await assert.rejects(act('run',run));Object.assign(session,previous);
  }
  await assert.rejects(act('purge',{session:id},'other'));
  await assert.rejects(act('stop',{session:'other'}));
  status.recovery_required=true;await assert.rejects(act('run',run));status.recovery_required=false;
  await act('run',{...run,target:'ignored'});
  assert.equal(sent.length,2);assert.equal(sent[1].path,'/api/guided-run');
  assert.equal(sha(sent[1].body.candidate),sent[0].body.candidate_hash);
  assert(!('target' in sent[1].body));
  const allowed={valid:true,decision:'allow',receipt_count:1,status:200,body:'SECRET'};
  session.report={production_applied:false,verdict:'FAIL',sandbox_restored:true,findings:[{code:'SECRET'}],
    cases:[{expect:'allow',lanes:{baseline:allowed,candidate:{decision:'block',receipt_count:0,valid:false,status:403}}}]};
  const v=await act('status');
  assert.deepEqual(v.cases[0].candidate,{decision:'block',status:403,valid:false});
  assert.equal(v.verdict,'FAIL');assert(!JSON.stringify(v).includes('SECRET'));
  await assert.rejects(act('run',run));
  await act('purge',{session:id});assert.equal(sent[2].path,'/api/guided-purge');
});

test('failed or partial readiness issues no ticket and prevents start',async()=>{
  for(const key of Object.keys(ready().checks)){
    const {act,params,report,g,sent}=guided();
    report.checks[key]=false;
    const r=await act('review',params);
    assert.equal(r.assessment.ok,false);
    assert.equal(r.ticket,undefined);
    await assert.rejects(act('start',{...params,confirm:g.source,ticket:'invented'}));
    assert.equal(sent.length,0);
  }
  const {report,act,params}=guided();
  delete report.checks.load;
  await assert.rejects(act('review',params));
});
test('emergency stop and crash recovery are scoped to the current operation',async()=>{
  const {start,act,sent,status,g}=guided();
  const {id}=await start();
  assert.equal(sent[0].body.fingerprint,ready().fingerprint);
  status.busy=true;status.session.state='capturing';
  await assert.rejects(act('emergency',{session:id},'another'));
  await assert.rejects(act('emergency',{session:'old'}));
  await act('emergency',{session:id,job:'tamper'});
  assert.deepEqual(sent.at(-1),{path:'/api/guided-emergency',body:{job:sent[0].body.job}});
  delete status.session;status.pending_job=sent[0].body.job;
  await act('emergency');
  status.busy=false;delete status.pending_job;
  await assert.rejects(act('recover',{confirm:g.source}));
  status.source_journal=true;
  await assert.rejects(act('recover',{confirm:'wrong'}));
  await act('recover',{confirm:g.source});
  assert.deepEqual(sent.at(-1),{path:'/api/guided-recover',body:{scope:g.scope}});
});

function setupFixture(){
  const sent=[],status={mode:'live',busy:false,production_applied:false,recovery_required:false,source_journal:false};
  const plan={state:'create',hostname:'lab.example.test',vip:'192.0.2.22:443',simulator:'192.0.2.10:9444',
    fingerprint:'1'.repeat(64),secret:'hidden',objects:Array.from({length:12},(_,i)=>({type:'pool',name:'/Common/demo'+i,exists:false,body:'hidden'}))};
  const b=bridge(async(path,body)=>{
    if(path==='/api/status')return status;
    if(path==='/api/ve-preview'){assert.deepEqual(body,{});return plan}
    assert.equal(path,'/api/ve-apply');sent.push(body);return {queued:true};
  },false,'sandbox',false,true);
  return {plan,status,sent,b,run:(op,data={},owner='one')=>b.action('ve-'+op,data,owner,()=>true)};
}
test('VE approval is single use, bound to the operator, redacted and limited to the reviewed operation',async()=>{
  const {plan,sent,run,b}=setupFixture();
  const r=await run('preview',{target:'ignored'});
  assert.ok(!JSON.stringify(r).includes('hidden')&&!r.fingerprint);
  const data={ticket:r.ticket,confirm:r.hostname,state:'recover',management:'ignored'};
  await assert.rejects(run('apply',data,'two'));
  await run('apply',data);
  await assert.rejects(run('apply',data));
  data.ticket=(await run('preview')).ticket;b.logout('one');
  await assert.rejects(run('apply',data));
  data.ticket=(await run('preview')).ticket;
  await assert.rejects(run('apply',{...data,confirm:'wrong.test'}));
  assert.deepEqual(sent,[{state:'create',fingerprint:plan.fingerprint,confirm:r.hostname}]);
});
test('VE setup refuses expired tickets, active jobs, malformed readback and disabled access',async t=>{
  t.mock.timers.enable({apis:['Date'],now:1});
  const {plan,status,sent,run}=setupFixture();
  await assert.rejects(fixture().action('ve-preview'));
  const {ticket,hostname}=await run('preview');
  t.mock.timers.tick(120001);
  await assert.rejects(run('apply',{ticket,confirm:hostname}));
  for(const key of ['busy','recovery_required','source_journal']){
    status[key]=true;await assert.rejects(run('preview'));status[key]=false;
  }
  status.session={state:'ready'};await assert.rejects(run('preview'));status.session=null;
  plan.state='ready';await assert.rejects(run('preview'));
  plan.state='blocked';plan.code='leaked error';
  assert.deepEqual(await run('preview'),{state:'blocked',code:'config'});
  assert.equal(sent.length,0);
});

test('live replay drops unknown violation lists and raw evidence without erasing confirmed empty lists',async()=>{
  const {act,status,start}=guided();
  await start();
  const lane={valid:true,decision:'allow',receipt_count:1,status:200,body:'private',headers:['private']};
  status.session.report={verdict:'PASS',sandbox_restored:true,production_applied:false,cases:[
    {expect:'allow',lanes:{baseline:{...lane,violations:[]},candidate:{...lane,violations:['VIOL_URL','VIOL_PRIVATE'],signals:['private','status']}}}
  ]};
  let result=await act('status');
  assert.equal(result.verdict,'INCONCLUSIVE');
  assert.deepEqual(result.cases[0].baseline.violations,[]);
  assert.equal(result.cases[0].candidate.violations,undefined);
  assert.deepEqual(result.cases[0].candidate.signals,['status']);
  assert(!JSON.stringify(result).toLowerCase().includes('private'));
  status.session.report.cases[0].lanes.candidate.violations=['VIOL_URL'];
  result=await act('status');
  assert.deepEqual(result.cases[0].candidate.violations,['VIOL_URL']);
});

test('staging evidence requires a reviewed PASS, matching draft, session, job and purge',async()=>{
  const {b,act,start,status}=guided();
  const {session,run}=await start();
  const hash=session.guided.candidate_hash;
  status.source_journal=false;
  await act('run',run);
  const allow={valid:true,decision:'allow',receipt_count:1,status:200};
  const block={valid:true,decision:'block',receipt_count:0,status:403};
  session.records=2;
  session.report={production_applied:false,verdict:'PASS',sandbox_restored:true,
    cases:[{expect:'allow',lanes:{baseline:allow,candidate:allow}},{expect:'block',lanes:{baseline:block,candidate:block}}]};
  assert.equal((await act('status')).verdict,'PASS');
  await assert.rejects(b.requireTest('one',hash));
  await act('purge',{session:session.id});
  Object.assign(session,{state:'purged',records:0,encrypted_bytes:0,report:{verdict:'PASS'}});
  await b.requireTest('one',hash,[{version:'17.1.0',build:'1',schema:'17.1 field index'}]);
  await assert.rejects(b.requireTest('one',hash,[{version:'17.1.0',build:'2',schema:'17.1 field index'}]));
  await assert.rejects(b.requireTest('one','b'.repeat(64)));
  await assert.rejects(b.requireTest('two',hash));
  status.source_journal=true;
  await assert.rejects(b.requireTest('one',hash));
  status.source_journal=false;
  b.logout('one');
  await assert.rejects(b.requireTest('one',hash));
});
