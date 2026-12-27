// Synthetic Replay only. Exercise the shipped MCP client, HTTPS transport and
// restricted action policy without requiring a lab or granting write access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {existsSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:https';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {actions,runAction} from '../lib/action-tools.mjs';
import {bridge,controller} from '../sandbox.mjs';
import {sha,workspaceRecord} from '../fleet.mjs';
import readiness from './readiness.cjs';

const raw=readFileSync(new URL('../samples/portal.json',import.meta.url),'utf8');
const original=sha(raw),candidate=workspaceRecord(raw);
const capture={raw,original,route:'shop.example.test|/catalog',capture_seconds:25,sample_percent:1,max_records:25};
const session='1'.repeat(32),job='2'.repeat(32),scope='3'.repeat(64);
const source='/Common/source',hostname='ve.example.test';
const control={session,job};
function state(){
 return {mode:'live',busy:false,source_journal:false,recovery_required:false,production_applied:false,
  guided:{scope,source,ip:'192.0.2.1',port:443,ve:hostname,sandbox:'/Common/sandbox',routes:[capture.route],sample:5},
  operation:{state:'complete'}};
}
function captureSession(){
 const lane={valid:true,decision:'allow',receipt_count:1,status:200,body:'private-body'};
 const deny={valid:true,decision:'block',receipt_count:0,status:403};
 return {id:session,state:'ready',cleanup_verified:true,cancelled:false,capture_gaps:0,records:2,seconds_left:120,
  guided:{scope,job,original,candidate_hash:candidate.hash,route:capture.route},
  report:{verdict:'PASS',sandbox_restored:true,production_applied:false,findings:[],cases:[
   {expect:'allow',lanes:{baseline:lane,candidate:{...lane}}},
   {expect:'block',lanes:{baseline:deny,candidate:{...deny}}}
  ]}};
}
async function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'studio-mcp-replay-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const key=join(dir,'key'),cert=join(dir,'cert'),token=join(dir,'token');
 const gitSSL=join(process.env.ProgramFiles||'','Git','usr','bin','openssl.exe');
 const ssl=process.platform==='win32'&&existsSync(gitSSL)?gitSSL:'openssl';
 execFileSync(ssl,['req','-x509','-nodes','-newkey','rsa:2048','-days','1','-subj','/CN=localhost',
  '-addext','subjectAltName=IP:127.0.0.1','-keyout',key,'-out',cert],{stdio:'ignore'});
 const secret=randomBytes(32).toString('hex');
 writeFileSync(token,secret,{mode:0o600});
 const data=state(),assessment=readiness();
 const plan={state:'create',fingerprint:'4'.repeat(64),hostname,vip:'192.0.2.2:443',simulator:'192.0.2.3:8443',
  objects:Array.from({length:12},(_,i)=>({type:'pool',name:'/Common/fixture'+i,exists:false,body:'private-body'}))};
 const calls=[],seen=new Set();
 const server=createServer({key:readFileSync(key),cert:readFileSync(cert)},async(req,res)=>{
  let payload='';
  for await(const chunk of req)payload+=chunk;
  if(req.headers.authorization!=='Bearer '+secret){res.writeHead(401);res.end();return}
  calls.push([req.method,req.url,payload&&JSON.parse(payload)]);
  const reply={'/api/status':data,'/api/guided-preflight':assessment,'/api/ve-preview':plan}[req.url];
  res.writeHead(reply?200:202,{'content-type':'application/json'});
  res.end(JSON.stringify(reply??{queued:true}));
 });
 server.listen(0,'127.0.0.1');
 await once(server,'listening');
 t.after(()=>server.close());
 const sandbox=controller({REPLAY_CONTROLLER:'https://127.0.0.1:'+server.address().port,
  TOKEN_FILE:join(dir,'studio-token'),REPLAY_TOKEN_FILE:token,REPLAY_CA_FILE:cert,
  ALLOW_GUIDED_REPLAY:'yes',ALLOW_VE_PROVISIONING:'yes',ALLOW_SANDBOX_TEST:'yes'});
 const match=(digest,ip)=>digest===original&&ip===data.guided.ip?{original,policy:'fixture'}:null;
 const invoke=(name,body={},owner='operator',valid=()=>true)=>runAction('sandbox/'+name,body,args=>{
  seen.add('sandbox/'+name);
  return sandbox.action(name,args,owner,valid,match);
 });
 return {invoke,data,assessment,plan,calls,seen};
}

test('all 15 sandbox tools use their scoped Replay contracts over loopback HTTPS',async t=>{
 const {invoke,data,assessment,plan,calls,seen}=await fixture(t);
 assert.equal((await invoke('status')).writes,false);
 await assert.rejects(invoke('status',{},'expired',()=>false),/Sign in again/);
 assert.equal((await invoke('guided-status',{original})).connected,true);
 assert.equal((await invoke('ve-status')).busy,false);
 const preview=await invoke('ve-preview');
 assert.equal(preview.previewOnly,true);
 assert.equal(preview.ticket,undefined);
 assert.doesNotMatch(JSON.stringify(preview),/private-body|fingerprint/);
 await assert.rejects(invoke('ve-apply',{ticket:'forged',confirm:hostname}),/Preview again/);
 const review=await invoke('guided-review',capture);
 assert.equal(review.previewOnly,true);
 assert.equal(review.ticket,undefined);
 assert.equal(review.assessment.ok,true);
 assert.deepEqual(calls.at(-1),['POST','/api/guided-preflight',{scope,source_id:'fixture',original,
  candidate_hash:candidate.hash,route:capture.route,capture_seconds:25,sample_percent:1,max_records:25}]);
 assessment.software={version:'17.5.1.6',build:'0.0.25'};
 await assert.rejects(invoke('guided-review',capture),/No reviewed policy schema/);
 const count=calls.length;
 for(const [name,args] of [
  ['review',{mode:'blocking'}],['test',{ticket:'forged',confirm:session}],
  ['guided-start',{...capture,confirm:source,ticket:'forged'}],
  ['guided-run',{session,original,raw,confirm:session.slice(-8)}]
 ])await assert.rejects(invoke(name,args),/disabled/);
 assert.equal(calls.length,count);
 const queue=async(name,args,expected)=>{
  assert.deepEqual(await invoke(name,args),{queued:true});
  assert.deepEqual(calls.at(-1),['POST','/api/'+name,expected]);
 };
 data.session=captureSession();
 data.session.state='capturing';
 await assert.rejects(invoke('guided-stop',{session:'stale'}),/session changed/);
 await queue('guided-stop',{session},control);
 data.session.state='testing';
 data.busy=true;
 await queue('guided-cancel',{session},control);
 await queue('guided-emergency',{session},{job});
 data.busy=false;
 data.session.state='ready';
 await queue('guided-purge',{session},control);
 data.session=null;
 data.source_journal=true;
 await assert.rejects(invoke('guided-recover',{confirm:'wrong'}),/Confirm/);
 await queue('guided-recover',{confirm:source},{scope});
 data.source_journal=false;
 plan.state='recover';
 const {ticket}=await invoke('ve-preview');
 const approval={ticket,confirm:hostname};
 await assert.rejects(invoke('ve-apply',approval,'other'),/Preview again/);
 await queue('ve-apply',approval,{state:'recover',fingerprint:plan.fingerprint,confirm:hostname});
 await assert.rejects(invoke('ve-apply',approval),/Preview again/);
 assert.equal(seen.size,15);
 assert.deepEqual(seen,new Set([...actions.keys()].filter(k=>k.startsWith('sandbox/'))));
});

test('both MCP status tools reject contradictory live PASS evidence and redact payloads',async t=>{
 const {invoke,data}=await fixture(t);
 for(const name of ['status','guided-status']){
  data.session=captureSession();
  const ok=await invoke(name);
  assert.equal(ok.verdict,'PASS');
  assert.doesNotMatch(JSON.stringify(ok),/private-body/);
  for(const invalidate of [
   x=>x.report.cases[0].lanes.candidate.receipt_count=0,
   x=>x.report.cases[1].lanes.baseline.decision='allow',
   x=>x.report.cases[0].lanes.candidate.signals=['body'],
   x=>x.report.sandbox_restored=false,
   x=>x.report.findings.push({code:'sandbox_restore_required'}),
   x=>x.report.findings={code:'untrusted'},
   x=>x.cancelled=true,
   x=>x.state='testing',
   ()=>data.source_journal=true,
   ()=>delete data.busy
  ]){
   data.session=captureSession();
   invalidate(data.session);
   assert.equal((await invoke(name)).verdict,'INCONCLUSIVE',name+' '+invalidate);
   Object.assign(data,state());
  }
 }
});

// The live transport refuses these four operations. Validate their request
// shape and review binding separately with no transport or credentials.
test('in-memory Replay fixture binds mode patches and draft replay to reviewed tickets',async()=>{
 const data=state(),sent=[];
 const sandbox=bridge(async(path,body)=>{
  if(path==='/api/status')return data;
  if(path==='/api/snapshots')return {'/mgmt/tm/asm/policies/fixture':'a'.repeat(64)};
  if(path==='/api/guided-preflight')return readiness();
  sent.push({path,body});
  return {queued:true};
 },true,'fixture',true);
 const call=(op,body)=>runAction('sandbox/'+op,body,args=>
  sandbox.action(op,args,'fixture',()=>true,()=>({original,policy:'fixture'})));
 data.session=captureSession();
 delete data.session.guided;
 delete data.session.report;
 const mode=await call('review',{mode:'blocking'});
 const accepted={ticket:mode.ticket,confirm:session};
 await assert.rejects(call('test',{...accepted,proposal:{}}),/Invalid fields/);
 await call('test',accepted);
 await assert.rejects(call('test',accepted),/Review/);
 assert.equal(sent[0].path,'/api/test');
 assert.deepEqual(sent[0].body.proposal.operations,[{op:'patch',path:'/mgmt/tm/asm/policies/fixture',
  expected_hash:'a'.repeat(64),body:{enforcementMode:'blocking'}}]);
 data.session=null;
 const {ticket}=await call('guided-review',capture);
 await call('guided-start',{...capture,ticket,confirm:source});
 assert.equal(sent[1].path,'/api/guided-start');
 assert.equal(sent[1].body.raw,undefined);
 data.session={...captureSession(),guided:sent[1].body};
 delete data.session.report;
 const run={session,original,raw,confirm:session.slice(-8)};
 await assert.rejects(call('guided-run',{...run,original:'e'.repeat(64)}),/Verify/);
 await call('guided-run',run);
 assert.equal(sent.length,3);
 assert.equal(sent[2].path,'/api/guided-run');
 assert.equal(sha(sent[2].body.candidate),sent[1].body.candidate_hash);
});
