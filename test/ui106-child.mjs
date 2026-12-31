// Disposable attended UI controller. Only the reserved supervisor holds
// the actual guest connection and probe client. This file never invokes ssh.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {existsSync,lstatSync,readdirSync,readFileSync,unlinkSync} from 'node:fs';
import {registerHooks,syncBuiltinESMExports} from 'node:module';
import os from 'node:os';
import {isAbsolute,join,resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {setTimeout as sleep} from 'node:timers/promises';
import {pathToFileURL} from 'node:url';
import {attendedEndpoint} from './temporal-child.mjs';

const file=name=>pathToFileURL(resolve(name)).href;
// This worker is copied next to the operator package. Never accept a
// command, inverse, path, profile or arbitrary fixture from the browser.
const fixed={
 node:['create ltm node /Common/studio_trial_node address 192.0.2.167','delete ltm node /Common/studio_trial_node'],
 cache:['create ltm dns cache transparent /Common/studio_cache description Regional',
  'delete ltm dns cache transparent /Common/studio_cache'],
 resolver:['create ltm dns cache resolver /Common/studio_resolver description Regional',
  'delete ltm dns cache resolver /Common/studio_resolver'],
 app:['create sys application service /Common/qa_app template none','delete sys application service /Common/qa_app.app/qa_app'],
 dos:['create security dos profile /Common/qa_dos description qa','delete security dos profile /Common/qa_dos'],
 linked:['create apm policy access-policy /Common/qa_access type access-policy\n'+
  'create apm profile access /Common/qa_ap access-policy /Common/qa_access log-settings add { /Common/default-log-setting }',
  'delete apm profile access /Common/qa_ap\ndelete apm policy access-policy /Common/qa_access'],
 filter:['create apm url-filter /Common/qa_filter description qa','delete apm url-filter /Common/qa_filter'],
 bot:['create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled',
  'delete security bot-defense profile /Common/qa_bot']
};
const history=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];
const delivery=['RETAINED','RESTORED'];
let phase='bootstrap',tokenPath,tokenFile;
function fail(){
 process.stderr.write('UI106 '+phase+'\n');
 process.exit(1);
}
process.once('uncaughtException',fail);
process.once('unhandledRejection',fail);
function removeToken(){
 // Only remove the operator token created by this disposable process.
 if(!tokenFile)return;
 const stat=lstatSync(tokenPath,{bigint:true});
 assert.ok(stat.isFile()&&stat.dev===tokenFile.dev&&stat.ino===tokenFile.ino);
 unlinkSync(tokenPath);
 tokenFile=null;
}
process.once('exit',()=>{try{removeToken()}catch{}});
process.umask(0o077);
process.noDeprecation=true;
// The supervisor pipe carries JSON frames only. Keep application diagnostics,
// local paths, tokens and browser state out of the test transcript.
for(const method of ['log','info','warn','error','debug'])console[method]=()=>{};

async function run(){
 const [directory]=process.argv.slice(2);
 assert.ok(process.argv.length===3&&isAbsolute(directory)&&!process.stdin.isTTY&&!process.stdout.isTTY);
 const home=resolve(directory);
 assert.equal(JSON.parse(readFileSync('package.json','utf8')).version,'1.0.6');
 const ep=attendedEndpoint({onFault:fail});
 process.stdin.once('end',()=>{if(phase!=='complete')fail()});
 const {platform,port,target,fixture}=await ep.receive('fixture,platform,port,target');
 const platforms=['win32','linux','docker'];
 assert.ok(platforms.includes(platform)&&process.platform===(platform==='docker'?'linux':platform));
 const firstPort=19601+platforms.indexOf(platform)*2;
 assert.ok([firstPort,firstPort+1].includes(port)&&typeof target==='string'&&/^[a-f0-9]{64}$/.test(target));
 assert.ok(typeof fixture==='string'&&Object.hasOwn(fixed,fixture));
 const [change,undo]=fixed[fixture];

 // Match the installed controller's identity lookup, including on Windows.
 phase='isolation';
 const user={...os.userInfo(),homedir:home};
 os.userInfo=()=>({...user});
 os.homedir=()=>home;
 syncBuiltinESMExports();
 // Check the disposable directory before redirecting USERPROFILE. Starting
 // PowerShell for the ACL check can create AppData in a new Windows profile.
 const {controllerDir,enrollmentDir,privatePaths,initializeEnrollment,readEnrollment}=await import(file('lib/controller-store.mjs'));
 privatePaths(home);
 assert.deepEqual(readdirSync(home),[]);
 for(const key of Object.keys(process.env)){
  if(!/^(PATH|SystemRoot|WINDIR|COMSPEC|TEMP|TMP|TMPDIR|LANG|PATHEXT)$/i.test(key))delete process.env[key];
 }
 Object.assign(process.env,{HOME:home,USERPROFILE:home,PORT:String(port)});
 assert.equal(controllerDir,join(home,'.insight-studio-controller'));
 assert.equal(enrollmentDir,join(home,'.insight-studio-live'));
 assert.ok(!existsSync(controllerDir)&&!existsSync(enrollmentDir));
 if(fixture!=='node'){
  const {planQualification}=await import(file('lib/plan-qualification.mjs'));
  const {requireBatch107}=await import(file('lib/qualification107.mjs'));
  assert.ok(planQualification());
  assert.equal(requireBatch107(change.split('\n'),undo.split('\n')),true);
 }
 const {hash}=await import(file('lib/live-verify.mjs'));
 const {sshArguments}=await import(file('lib/plan-runtime.mjs'));
 // A synthetic, non-routable enrollment bound to this trial's target digest.
 const cfg={management:'192.0.2.50',service:'192.0.2.51',user:'studio_qa'};
 const hostKey='ssh-ed25519 '+Buffer.concat([Buffer.from('0000000b','hex'),Buffer.from('ssh-ed25519'),
  Buffer.from('00000020','hex'),Buffer.from(hash('ui106/'+target),'hex')]).toString('base64');
 initializeEnrollment({...cfg,hostKey,before:hash('A'),after:hash('A')});
 const enrollment=readEnrollment();
 const enrolled=hash(JSON.stringify([cfg,enrollment.hosts]));
 const expectedGuest=sshArguments(cfg,join(enrollmentDir,'known_hosts'));
 const actions=['review','deploy','rollback'];
 const guests=['inspect','review','inspect','deploy','rollback'];
 const probes=['before','before','after','before'];
 let receipt,probeActive=false;

 // Keep the packaged browser routes, session checks, actor, journal, plan
 // verifier, Temporal and MCP intact. No direct device transport is loaded
 // by the plan adapter. A single probe request represents sixteen samples.
 phase='transport';
 const actor=file('lib/plan-mcp.mjs'),operator=file('scripts/studio-plans.mjs');
 const key='ui106-'+randomUUID();
 const bridge={
  openGuest(args,program){
   assert.deepEqual(args,expectedGuest);
   const mode=/^action=(inspect|review|deploy|rollback)$/m.exec(program)?.[1];
   assert.ok(mode&&guests.shift()===mode);
   return ep.guest(program);
  },
  async probe(which){
   assert.ok(!probeActive&&probes.length&&probes.shift()===which);
   probeActive=true;
   try{return (await ep.receive('passed',{type:'probe',phase:which})).passed===true}
   finally{probeActive=false}
  },
  async plan(call,action,args,host){
   assert.equal(host.target,enrolled);
   if(action!=='status'){
    assert.equal(actions.shift(),action);
    assert.deepEqual(args,action==='review'?{change}:{receipt});
   }
   const value=await call(action,args,{...host,probe:bridge.probe});
   if(action==='review'){
    assert.ok(value.status==='REVIEWED'&&value.change===change&&value.undo===undo);
    receipt=value.receipt;
   }
   return value;
  }
 };
 globalThis[key]=bridge;
 const source=text=>({shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(text)});
 let connected=false,wrapped=false;
 const hook=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===actor&&name==='./plan-runtime.mjs'){
   connected=true;
   return source('export const openGuest=globalThis['+JSON.stringify(key)+'].openGuest');
  }
  if(ctx.parentURL===operator&&name==='../lib/plan-mcp.mjs'){
   wrapped=true;
   return source('import {callPlan as call} from '+JSON.stringify(actor)+';'+
    'const bridge=globalThis['+JSON.stringify(key)+'];export const callPlan=(...args)=>bridge.plan(call,...args)');
  }
  return next(name,ctx);
 }});
 try{await import(operator)}finally{hook.deregister();delete globalThis[key]}
 assert.ok(connected&&wrapped);

 phase='startup';
 await import(file('studio.mjs'));
 const {deliveryStatus,stopDelivery}=await import(file('delivery/controller.mjs'));
 tokenPath=join(controllerDir,'operator.token');
 privatePaths(controllerDir,['operator.token']);
 tokenFile=lstatSync(tokenPath,{bigint:true});
 const token=readFileSync(tokenPath,'utf8');
 assert.match(token,/^[a-f0-9]{64}$/);
 const deadline=Date.now()+360000;
 async function waitUntil(done){
  while(Date.now()<deadline){
   const status=await deliveryStatus();
   assert.ok(status.mode==='LOCAL'&&status.state!=='UNAVAILABLE');
   if(status.state==='READY'&&done(status))return;
   await sleep(250);
  }
  throw Error('UI_TIMEOUT');
 }
 await waitUntil(status=>status.last===null);
 const serving=await fetch('http://127.0.0.1:'+port+'/readyz',{redirect:'error',signal:AbortSignal.timeout(3000)});
 assert.ok(serving.ok&&(await serving.json()).serving===true);
 phase='browser';
 await ep.send({type:'browser',port,token,fixture});
 await waitUntil(status=>!probeActive&&!probes.length&&status.last?.op==='rollback'&&status.last.stage==='RESTORED');
 assert.ok(!actions.length&&!guests.length&&/^[a-f0-9]{64}$/.test(receipt));
 phase='finish';
 const {finish}=await ep.receive('finish',{type:'ready-to-finish'});
 assert.equal(finish,true);

 phase='journal';
 assert.deepEqual(readEnrollment(),enrollment);
 const state=await deliveryStatus();
 assert.ok(state.mode==='LOCAL'&&state.state==='READY'&&state.last?.stage==='RESTORED');
 await stopDelivery();
 const dir=join(controllerDir,'delivery');
 privatePaths(dir,['deliveries.sqlite','local-store.json']);
 assert.ok(!existsSync(join(dir,'postgres','data','postmaster.pid')));
 const journal=new DatabaseSync(join(enrollmentDir,'live.sqlite'),{readOnly:true});
 const ledger=new DatabaseSync(join(dir,'deliveries.sqlite'),{readOnly:true});
 try{
  const rows=journal.prepare('SELECT id,target,stage,plan FROM changes').all();
  assert.equal(rows.length,1);
  const [row]=rows,plan=JSON.parse(row.plan);
  assert.ok(row.id===receipt&&row.target===enrolled&&row.stage==='RESTORED');
  assert.ok(plan.kind==='wizard-v1'&&plan.change===change&&plan.undo===undo);
  assert.deepEqual(journal.prepare('SELECT id,stage FROM history ORDER BY rowid').all().map(r=>[r.id,r.stage]),
   history.map(stage=>[receipt,stage]));
  const records=ledger.prepare("SELECT op,receipt,stage FROM deliveries WHERE op!='check' ORDER BY rowid").all();
  assert.deepEqual(records.map(r=>[r.op,r.receipt,r.stage]),[['deploy',receipt,delivery[0]],['rollback',receipt,delivery[1]]]);
  assert.equal(ledger.prepare('SELECT count(*) AS n FROM unresolved_activity').get().n,0);
 }finally{journal.close();ledger.close()}
 removeToken();
 phase='complete';
 await ep.send({type:'complete',history,delivery});
 ep.close();
 process.exit(0);
}
run().catch(fail);
