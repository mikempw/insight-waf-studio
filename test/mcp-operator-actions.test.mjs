// Synthetic end-to-end exercises. Only Studio, SQLite, SDK, Rust and WASM
// are real here. The SSH stream, service samples and lab replies are fixtures.
import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createServer} from 'node:http';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {existsSync,mkdtempSync,readFileSync,writeFileSync} from 'node:fs';
import {rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {sha,render} from '../fleet.mjs';
import {compile,defaults} from '../public/policy.mjs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {actions} from '../lib/action-tools.mjs';

// Run as a preload in the disposable server and its lab child only.
// This never patches the test runner, the installed app or a user's home.
async function preload(home){
 if(!(await import('node:worker_threads')).isMainThread)return;
 const {default:os}=await import('node:os');
 const {default:subprocess}=await import('node:child_process');
 const {default:http}=await import('node:http');
 const {default:assert}=await import('node:assert/strict');
 const {PassThrough}=await import('node:stream');
 const {createHash}=await import('node:crypto');
 const {syncBuiltinESMExports}=await import('node:module');
 const {join}=await import('node:path');
 const {pathToFileURL}=await import('node:url');
 const {readFileSync,existsSync}=await import('node:fs');
 const moduleAt=f=>import(pathToFileURL(join(process.cwd(),f)));
 const {transactionEvidence}=await moduleAt('test/rc72-evidence.mjs');
 const hash=s=>createHash('sha256').update(s).digest('hex');
 const identity={...os.userInfo(),homedir:home};
 os.userInfo=()=>identity;
 if(process.env.STUDIO_LIVE_PLANS==='yes'){
  syncBuiltinESMExports();
  process.umask(0o077);
  const {privatePaths,controllerDir}=await moduleAt('lib/controller-store.mjs');
  assert.equal(controllerDir,join(home,'.insight-studio-controller'));
  privatePaths(controllerDir,[],true);
  const delivery=await moduleAt('delivery/controller.mjs');
  await delivery.startDelivery();
  assert.equal((await delivery.deliveryStatus()).state,'READY');
 }
 const base='ltm node /Common/n { address 192.0.2.10 connection-limit 10 }';
 const change='modify ltm node /Common/n connection-limit 11';
 const inverse='modify ltm node /Common/n connection-limit 10';
 const profile={account_sha256:'a'.repeat(64),build:'0.0.25',ha:'Standalone',ltm_level:'nominal',
  ltm_sha256:hash(base),network_sha256:'b'.repeat(64),permission_probe:'read-and-discard',running_sha256:'c'.repeat(64),
  schema:'bigip-offline/lab-v1',target:'17.5.1.6',transport:'interactive'};
 subprocess.execFile=(cmd,[op,listing,batch],options,cb)=>{
  assert.match(cmd,/bigip-offline$/);
  const reply=data=>cb(null,JSON.stringify(data));
  if(op==='lab-probe')return reply({status:'REVIEW',sent:0,base,profile});
  assert.equal(readFileSync(listing,'utf8'),base);
  assert.equal(readFileSync(batch,'utf8'),change);
  const offline=transactionEvidence(base,change,inverse);
  if(op==='transaction')return reply(offline);
  assert.equal(op,'compare-on-trusted-device');
  const device={profile_sha256:hash(JSON.stringify(profile)),native_verified:true,status:'NATIVE_PASS',unchanged:true};
  reply({mode:'trusted-comparison',status:'PASS',same_baseline_verified:true,native_verified:true,forward_comparison_status:'PASS',
   agreement:'BOTH_PASS',device,rehearsal:{...device,unchanged:!existsSync(join(home,'changed'))},offline});
 };
 // Keep the adapter's POSIX temporary directory inside this fixture on Windows.
 if(process.platform==='win32'){
  const {default:fs}=await import('node:fs/promises');
  const make=fs.mkdtemp;
  fs.mkdtemp=prefix=>{assert.equal(prefix,'/tmp/studio-verify-');return make(join(home,'verify-'))};
 }
 let applied=false;
 http.get=({host},receive)=>{
  assert.equal(host,'192.0.2.20');
  const req=new PassThrough(),res=new PassThrough();
  queueMicrotask(()=>{
   res.statusCode=200;res.complete=true;receive(res);
   res.end(applied?(existsSync(join(home,'failed-probe'))?'error':'after'):'before');
   req.destroy();
  });
  return req;
 };
 const spawn=subprocess.spawn;
 subprocess.spawn=(cmd,args,opts)=>{
  if(cmd===process.execPath){
   assert.equal(args.at(-1),'lab-mcp.mjs');
   return spawn(cmd,args,opts);
  }
  assert.match(cmd,/[/\\]ssh(?:\.exe)?$/);
  assert.equal(args.at(-2),'operator@192.0.2.10');
  const child=new PassThrough({autoDestroy:false});
  child.stdin=new PassThrough();
  child.stdout=new PassThrough();
  const snap=()=>'17.5.1.6 0.0.25 nominal Standalone '+[applied?'f':'a','b','c'].map(x=>x.repeat(64)).join(' ');
  const inventory=()=>Buffer.from(applied?'ltm node /Common/n {\n    address 192.0.2.10\n    connection-limit 11\n}\n':base).toString('base64');
  const send=data=>child.stdout.write(data+'\n');
  let mode;
  child.stdin.on('data',chunk=>{
   const verb=chunk.toString().trim();
   if(!mode){
    const script=Buffer.from(verb,'base64').toString();
    mode=script.match(/^action=(inspect|deploy|rollback|review)$/m)[1];
    if(mode!=='inspect'){
     assert.ok(script.includes("forward=('"+change+"')"));
     assert.ok(script.includes("reverse=('"+inverse+"')"));
    }
    send('PTY '+snap());
    send('INFO '+'d'.repeat(64)+' '+'e'.repeat(64));
    send(inventory());
    send(mode==='inspect'?'CLOSED':'READY');
   }else if(verb==='APPLY'){
    assert.equal(mode,'deploy');assert.equal(applied,false);
    applied=true;
    send('APPLIED '+snap());send(inventory());send('REVERSIBLE');
   }else if(verb==='RESTORE'){
    assert.equal(applied,true);applied=false;send('RESTORED');
   }else if(verb==='RETAIN'){
    assert.equal(applied,true);send('RETAINED');
   }else{
    assert.equal(verb,'CLOSE');assert.equal(mode,'review');send('CLOSED');
   }
  });
  child.stdin.once('end',()=>{child.stdout.end();child.emit('close',0)});
  return child;
 };
 syncBuiltinESMExports();
 const {enrollmentDir}=await moduleAt('lib/controller-store.mjs');
 assert.equal(enrollmentDir,join(home,'.insight-studio-live'));
}

const doc=compile(defaults()),id='policy-1';
async function launch(t,mode){
 const home=mkdtempSync(join(tmpdir(),'studio-mcp-'));
 const tokenFile=join(home,'token'),pre=join(home,'fixture.mjs');
 const clients=[];
 let server,closed;
 t.after(async()=>{
  try{
   await Promise.all(clients.map(client=>client.close()));
  }finally{
   if(server&&server.exitCode===null&&server.signalCode===null)server.kill();
   // The exit event can precede closed pipes. Windows may still hold a
   // SQLite journal or child profile handle for a short time after close.
   await closed;
   await rm(home,{recursive:true,force:true,maxRetries:9,retryDelay:150});
  }
 });
 const listener=createServer().listen(0,'127.0.0.1');
 await once(listener,'listening');
 const port=String(listener.address().port);
 await new Promise(ok=>listener.close(ok));
 writeFileSync(pre,'await ('+preload.toString()+')('+JSON.stringify(home)+');');
 writeFileSync(tokenFile,randomBytes(32).toString('hex'),{mode:0o600});
 writeFileSync(join(home,'studio.json'),JSON.stringify({versions:[{id,doc,hash:sha(render(doc))}],activity:[],simulated:{}}));
 server=spawn(process.execPath,['--import',pathToFileURL(pre).href,'server.mjs'],{stdio:['ignore','pipe','inherit'],env:{
  HOME:home,USERPROFILE:home,SystemRoot:process.env.SystemRoot,PORT:port,BIND:'127.0.0.1',STUDIO_DATA:home,TOKEN_FILE:tokenFile,
  ...(mode==='deployment'?{STUDIO_LIVE_PLANS:'yes'}:{}),
  ...(mode==='lab'?{STUDIO_VERIFY_VE:'yes',VE_HOST:'192.0.2.10',VE_USER:'qa',VE_PINS:'/test/pins',VE_KEY:'/test/key'}:{})
 }});
 closed=new Promise(resolve=>server.once('close',resolve));
 await Promise.race([once(server.stdout,'data'),once(server,'exit').then(()=>{throw Error('Operator fixture failed to start')})]);
 async function connect(ops,receipt){
  const names=ops.map(op=>actions.get(op).definition.name);
  const client=new Client({name:'operator-test',version:'1'});
  clients.push(client);
  await client.connect(new StdioClientTransport({command:process.execPath,args:['studio-mcp.mjs'],stderr:'pipe',env:{
   HOME:home,USERPROFILE:home,STUDIO_MCP_PORT:port,STUDIO_MCP_TOKEN_FILE:tokenFile,STUDIO_MCP_TOOLS:names.join(','),
   ...(receipt?{STUDIO_MCP_RECEIPT:receipt}:{})
  }}));
  assert.deepEqual((await client.listTools()).tools.map(t=>t.name),['studio_offline_verify',...names]);
  return async(op,args={},fail=false)=>{
   const r=await client.callTool({name:actions.get(op).definition.name,arguments:args});
   assert.equal(r.isError,fail,op+' '+(r.isError?r.content[0].text:'unexpected acceptance'));
   return fail?r.content[0].text:r.structuredContent;
  };
 }
 return {connect,home};
}

function outcomes(home,op){
 const db=new DatabaseSync(join(home,'audit.sqlite'),{readOnly:true});
 try{
  const events=db.prepare('SELECT event FROM events ORDER BY seq').all().map(r=>JSON.parse(r.event));
  return events.filter(e=>e.op===op&&e.status!=='started').map(e=>e.status);
 }finally{db.close()}
}

for(const workspace of [false,true])test('MCP operator simulation binds '+(workspace?'workspace':'saved')+' policy, confirmation and owner',async t=>{
 const {connect,home}=await launch(t,'demo');
 const plan=workspace?'work-plan':'plan',stage=workspace?'work-stage':'stage';
 const call=await connect(['setup/status',plan,stage]);
 const other=await connect([stage]);
 const setup=await call('setup/status');
 assert.equal(setup.controllerState,'missing');
 assert.equal(setup.healthy,true);
 const input={...(workspace?{raw:render(doc)}:{id}),ids:['lab-1']};
 await call(plan,{...input,ids:['absent']},true);
 const prepare=async()=>{
  const p=await call(plan,input);
  assert.equal(p.demo,true);
  assert.deepEqual(p.ids,input.ids);
  assert.equal(p.hash.length,64);
  return {...input,confirm:p.name,ticket:p.ticket};
 };
 await other(stage,await prepare(),true);
 await call(stage,{...await prepare(),confirm:'wrong'},true);
 const approved=await prepare();

 const result=await call(stage,approved);
 assert.deepEqual(result.results,[{device:'lab-1',status:'Simulated'}]);
 await call(stage,approved,true);
 assert.deepEqual(outcomes(home,stage),['failed','failed','success','failed']);
 const studio=JSON.parse(readFileSync(join(home,'studio.json'),'utf8'));
 assert.deepEqual(studio.simulated,{'lab-1':approved.confirm});
 assert.equal(studio.activity.length,1);
});

const change='modify ltm node /Common/n connection-limit 11';
const inverse='modify ltm node /Common/n connection-limit 10';
test('MCP lab child binds snapshots to sessions and requires unchanged inverse rehearsal',async t=>{
 const {connect,home}=await launch(t,'lab');
 const inspect='verify/inspect',compare='verify/compare';
 const call=await connect([inspect,compare]),other=await connect([compare]);
 async function prepare(){
  const snapshot=await call(inspect);
  assert.equal(snapshot.version,'17.5.1.6');
  assert.equal(snapshot.sha256,sha(snapshot.base));
  return {id:snapshot.id,confirm:snapshot.host,change};
 }
 const first=await prepare();
 await other(compare,first,true);
 const report=await call(compare,first);
 assert.equal(report.state,'verified');
 assert.equal(report.inverse,sha(inverse));
 assert.equal(report.deploymentApproved,false);
 assert.equal(report.validationOnly,true);
 await call(compare,first,true);
 const second=await prepare();
 writeFileSync(join(home,'changed'),'');
 assert.match(await call(compare,second,true),/BLOCKED/);
 assert.deepEqual(outcomes(home,compare),['failed','success','failed','blocked']);
});

test('MCP isolated enrollment, review, pinned commit, replay refusal, rollback and service failure',
 {skip:!existsSync(nativePath)||process.getuid?.()===0?'Requires packaged native engine and an unprivileged controller':false},async t=>{
 const {connect,home}=await launch(t,'deployment');
 const enroll='deployment/enroll',status='deployment/status',review='deployment/review',deploy='deployment/deploy',rollback='deployment/rollback';
 const operator=await connect([enroll,status,review]);
 assert.equal((await operator(status)).status,'SETUP');
 const data={user:'operator',management:'192.0.2.10',service:'192.0.2.20',before:sha('before'),after:sha('after'),
  hostKey:'ssh-ed25519 '+Buffer.concat([Buffer.from('0000000b','hex'),Buffer.from('ssh-ed25519'),
    Buffer.from('00000020','hex'),Buffer.alloc(32,9)]).toString('base64')};
 await operator(enroll,{...data,service:data.management},true);
 assert.equal((await operator(enroll,data)).status,'ENROLLED');
 await operator(enroll,data,true);
 assert.equal((await operator(status)).status,'AVAILABLE');
 await operator(review,{change:'create cli transaction'},true);
 async function prepare(){
  const proposal=await operator(review,{change});
  assert.equal(proposal.undo,inverse);
  assert.equal(proposal.status,'REVIEWED');
  const receipt=proposal.receipt;
  return {receipt,apply:await connect([deploy,rollback],receipt)};
 }
 const {receipt,apply}=await prepare();
 await apply(deploy,{receipt:'f'.repeat(64)},true);
 assert.equal((await apply(deploy,{receipt})).status,'RETAINED');
 const retained=await operator(status);
 assert.equal(retained.receipt,receipt);
 assert.equal(retained.delivery.last.stage,'RETAINED');
 await apply(deploy,{receipt},true);
 assert.equal((await operator(status)).delivery.last.stage,'NOT_SENT');
 assert.equal((await apply(rollback,{receipt})).status,'RESTORED');
 await apply(rollback,{receipt},true);
 const next=await prepare();
 writeFileSync(join(home,'failed-probe'),'');
 assert.match(await next.apply(deploy,{receipt:next.receipt},true),/RECOVERED_FAILURE/);
 assert.equal((await operator(status)).status,'AVAILABLE');
 assert.equal((await operator(status)).delivery.last.stage,'RECOVERED_FAILURE');
 assert.deepEqual(outcomes(home,deploy),['success','failed','failed']);
 assert.deepEqual(outcomes(home,rollback),['success','failed']);
 const db=new DatabaseSync(join(home,'.insight-studio-live','live.sqlite'),{readOnly:true});
 try{
  assert.deepEqual(db.prepare('SELECT stage FROM history ORDER BY rowid').all().map(r=>r.stage),[
   'REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED',
   'REVIEWED','DISPATCHING','RESTORING','RESTORED'
  ]);
 }finally{db.close()}
});
