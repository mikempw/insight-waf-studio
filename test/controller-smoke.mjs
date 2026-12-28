// Run inside a disposable, network-isolated container with an empty home.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {homedir} from 'node:os';
import {readFileSync,existsSync} from 'node:fs';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as sleep} from 'node:timers/promises';
assert.equal(process.env.STUDIO_DISPOSABLE_SMOKE,'1');
assert.ok(!existsSync(homedir()+'/.insight-studio-live'));
assert.ok(!existsSync(homedir()+'/.insight-studio-controller'));
const origin='http://127.0.0.1:8090';
const app=spawn(process.execPath,['studio.mjs'],{stdio:'inherit'});
const closed=once(app,'close');
try{
 for(let i=0;i<40;i++){
  if(await fetch(origin+'/readyz').then(r=>r.ok).catch(()=>false))break;
  await sleep(250);
 }
 const token=readFileSync(homedir()+'/.insight-studio-controller/operator.token','utf8');
 let session;
 async function post(name,body={},expected=200){
  const r=await fetch(origin+'/api/'+name,{method:'POST',headers:{origin,'content-type':'application/json',
    ...(session?{'x-studio-session':session}:{authorization:'Bearer '+token})},body:JSON.stringify(body)});
  assert.equal(r.status,expected,name);return r.json();
 }
 session=(await post('session')).session;
 assert.ok((await post('state')).livePlans);
 let status=await post('deployment/status');
 assert.equal(status.status,'SETUP');
 for(let i=0;i<480&&status.delivery.state==='STARTING';i++){
  await sleep(250);
  status=await post('deployment/status');
 }
 assert.equal(status.delivery.mode,'LOCAL');
 assert.equal(status.delivery.state,'READY');
 const data={user:'operator',management:'192.0.2.10',service:'192.0.2.20',before:'b'.repeat(64),after:'a'.repeat(64),
  hostKey:'ssh-ed25519 '+Buffer.concat([Buffer.from('0000000b','hex'),Buffer.from('ssh-ed25519'),
    Buffer.from('00000020','hex'),Buffer.alloc(32,9)]).toString('base64')};
 await post('deployment/enroll',{...data,password:'ignored'},400);
 assert.equal((await post('deployment/enroll',data)).status,'ENROLLED');
 await post('deployment/enroll',data,400);
 assert.equal((await post('deployment/status')).status,'AVAILABLE');
 await post('deployment/deploy',{receipt:'a'.repeat(64)},400);
 await post('deployment/rollback',{receipt:'a'.repeat(64)},400);
 await post('deployment/status',{approved:true},400);
 const delivery=(await post('deployment/status')).delivery;
 assert.equal(delivery.last.op,'rollback');
 assert.equal(delivery.last.stage,'UNCONFIRMED');
 const require=createRequire(process.cwd()+'/studio.mjs');
 const {Client}=require('@modelcontextprotocol/sdk/client/index.js');
 const {StdioClientTransport}=require('@modelcontextprotocol/sdk/client/stdio.js');
 const client=new Client({name:'smoke',version:'1'});
 try{
  await client.connect(new StdioClientTransport({command:process.execPath,args:['studio-mcp.mjs'],
   env:{STUDIO_MCP_TOKEN_FILE:homedir()+'/.insight-studio-controller/operator.token',
    STUDIO_MCP_TOOLS:'studio_plan_status,bigip_devices,studio_setup_status'}}));
  assert.equal((await client.listTools()).tools.length,4);
  const call=name=>client.callTool({name,arguments:{}});
  assert.equal((await call('studio_plan_status')).structuredContent.status,'AVAILABLE');
  assert.deepEqual((await call('bigip_devices')).structuredContent.sources,[]);
  assert.equal((await call('studio_setup_status')).structuredContent.healthy,true);
  await assert.rejects(call('studio_plan_rollback'),{code:-32602});
 }finally{await client.close()}
 await post('deployment/review',{change:'create cli transaction'},400);
 console.log('PASS authenticated enrollment, journal status, re-enrollment refusal, invalid receipt and invalid tool input');
}finally{app.kill();await closed}
