// Synthetic only. The real SDK client, stdio bridge, HTTP controller, MCP
// handlers, policy and revision adapters run with a fake iControl endpoint.
import test from 'node:test';
import assert from 'node:assert/strict';
import {fork} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {EventEmitter,once} from 'node:events';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {actions} from '../lib/action-tools.mjs';
import {compile,defaults} from '../public/policy.mjs';

const host='192.0.2.8',policy='policy-qa',cve='CVE-2025-12345';
const base=compile(defaults());
const changed={policy:{...base.policy,enforcementMode:'blocking'}};
const creation={policy:{...base.policy,name:'second-policy'}};

async function fixture(){
 const token=readFileSync(join(process.env.STUDIO_DATA,'device.token'),'utf8');
 let doc=base,attached=false;
 process.on('message',op=>{
  if(op==='drift')doc=changed;
  if(op==='attach')attached=true;
  process.send('ready');
 });
 // No DNS, TLS socket or network connection leaves this fixture.
 tls.connect=opts=>{
  assert.equal(opts.host,host);
  assert.equal(opts.rejectUnauthorized,false);
  const socket=Object.assign(new EventEmitter(),{
   authorized:true,getProtocol:()=>'TLSv1.3',destroy(){socket.emit('close')},
   getPeerX509Certificate:()=>({validFromDate:new Date(0),validToDate:new Date(Date.now()+60000),
    checkIP:ip=>ip===host,fingerprint256:'fixture',toLegacyObject:()=>({})})
  });
  queueMicrotask(()=>{socket.emit('connect');socket.emit('secureConnect')});
  return socket;
 };
 function reply(path,body){
  const stats=entries=>({entries:{local:{nestedStats:{entries}}}});
  const row={id:policy,name:doc.policy.name,enforcementMode:doc.policy.enforcementMode,partition:'Common'};
  if(path==='/mgmt/tm/sys/version')return stats({Version:{description:'17.5.1.6'},Build:{description:'0.0.25'}});
  if(path==='/mgmt/tm/cm/failover-status')return stats({status:{description:'ACTIVE'},color:{description:'green'}});
  if(path==='/mgmt/tm/cm/sync-status')return stats({status:{description:'Standalone'},mode:{description:'standalone'}});
  if(path==='/mgmt/tm/cm/device-group')return {items:[]};
  if(path.startsWith('/mgmt/tm/asm/policies?'))return {items:[row],totalItems:1};
  if(path==='/mgmt/tm/asm/policies/'+policy)return {...row,generation:2,isModified:false,
   active:attached,virtualServers:attached?['/Common/site']:[]};
  if(path==='/mgmt/tm/asm/tasks/export-policy'){
   assert.deepEqual(body,{policyReference:{link:'https://localhost/mgmt/tm/asm/policies/'+policy},inline:true,format:'json',minimal:false});
   return {id:'export',status:'COMPLETED',file:JSON.stringify(doc)};
  }
  if(path==='/mgmt/tm/asm/signatures?$top=100&$skip=0')
   return {items:[{id:'signature',signatureId:200000001,revision:'3',references:[cve]}],totalItems:1};
  if(path==='/mgmt/tm/asm/policies/'+policy+'/signatures?$top=100&$skip=0')
   return {items:[{enabled:false,performStaging:true,signatureReference:{link:'https://localhost/mgmt/tm/asm/signatures/signature'}}],totalItems:1};
  assert.fail('Unexpected device action');
 }
 https.request=(opts,receive)=>{
  assert.equal(opts.hostname,host);
  assert.equal(opts.rejectUnauthorized,true);
  assert.ok(opts.headers['X-F5-Auth-Token']===token);
  assert.equal(opts.method,opts.path==='/mgmt/tm/asm/tasks/export-policy'?'POST':'GET');
  const request=new EventEmitter();
  request.end=data=>queueMicrotask(()=>{
   const result=reply(opts.path,data?JSON.parse(data):undefined);
   const response=Object.assign(new EventEmitter(),{statusCode:200});
   receive(response);
   response.emit('data',Buffer.from(JSON.stringify(result)));
   response.emit('end');
  });
  return request;
 };
 await import('../server.mjs');
}

if(process.argv[2]==='--fixture')await fixture();
else test('all BIG-IP device tools through authenticated stdio and the real Studio controller with synthetic iControl responses',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'studio-mcp-device-'));
 const operator=randomBytes(32).toString('hex'),token=randomBytes(32).toString('hex');
 const login=join(dir,'operator.token'),credential=join(dir,'device.token');
 writeFileSync(login,operator,{mode:0o600});
 writeFileSync(credential,token,{mode:0o600});
 const socket=createServer().listen(0,'127.0.0.1');
 await once(socket,'listening');
 const port=String(socket.address().port),origin='http://127.0.0.1:'+port;
 await new Promise(resolve=>socket.close(resolve));
 const child=fork(import.meta.filename,['--fixture'],{execArgv:[],stdio:['ignore','pipe','inherit','ipc'],
  env:{BIND:'127.0.0.1',PORT:port,TOKEN_FILE:login,STUDIO_DATA:dir,ALLOW_INACTIVE_CREATE:'yes',ALLOW_INACTIVE_UPDATE:'yes'}});
 const client=new Client({name:'device-qa',version:'1'});
 t.after(async()=>{
  await client.close();
  if(child.exitCode===null&&child.signalCode===null){
   const closed=once(child,'exit');child.kill();await closed;
  }
  rmSync(dir,{recursive:true,force:true,maxRetries:3});
 });
 await Promise.race([once(child.stdout,'data'),once(child,'exit').then(()=>assert.fail('Controller exited'))]);
 async function mutate(op){
  const ready=once(child,'message');
  child.send(op);
  assert.equal((await ready)[0],'ready');
 }
 let session;
 async function api(op,body={}){
  const r=await fetch(origin+'/api/'+op,{method:'POST',headers:{origin,'content-type':'application/json',
   ...(session?{'x-studio-session':session}:{authorization:'Bearer '+operator})},body:JSON.stringify(body)});
  const result=await r.json();
  assert.equal(r.status,200,op+' '+(result.error??''));
  return result;
 }
 session=(await api('session')).session;
 const application='orders',deployment='blue';
 await api('cve/scan',{application,deployment,scanId:'qa',scannedAt:'2025-02-01T00:00:00Z',
  findings:[{component:'demo',version:'1',status:'affected',cve}]});
 const {reviewDigest}=await api('cve/status');
 const {id}=await api('bigip/connect',{host,token});
 assert.equal(JSON.parse(readFileSync(join(dir,'studio.json'))).sources[0].id,id);
 const registry=[...actions].filter(([op])=>op.startsWith('bigip/')).map(([,entry])=>entry.definition.name);
 assert.equal(registry.length,13);
 await client.connect(new StdioClientTransport({command:process.execPath,
  args:[fileURLToPath(new URL('../studio-mcp.mjs',import.meta.url))],stderr:'pipe',
  env:{STUDIO_MCP_PORT:port,STUDIO_MCP_TOOLS:registry.join(','),STUDIO_MCP_TOKEN_FILE:login,
   STUDIO_MCP_DEVICE_ID:id,STUDIO_MCP_DEVICE_TOKEN_FILE:credential}}));
 const names=(await client.listTools()).tools.map(x=>x.name);
 assert.deepEqual(names,['studio_offline_verify',...registry]);
 const passed=new Set();
 async function invoke(op,args={},denied=false){
  const name='bigip_'+op;
  const output=await client.callTool({name,arguments:args});
  for(const secret of [session,token,operator])assert.ok(!JSON.stringify(output).includes(secret));
  assert.equal(output.isError,denied,name);
  if(denied)return;
  passed.add(name);
  return output.structuredContent;
 }
 assert.equal((await invoke('devices')).sources[0].connected,false);
 assert.equal((await invoke('probe',{id})).certificate.trusted,true);
 await invoke('connect',{id:'other'},true);
 await invoke('list',{id},true);
 assert.equal((await invoke('connect',{id})).id,id);
 assert.equal((await invoke('list',{id})).rows[0].id,policy);
 assert.equal((await invoke('compatibility',{id})).summary.standalone,true);
 const ref={id,policy};
 const {raw,original}=await invoke('export',{...ref,format:'json'});
 assert.deepEqual(JSON.parse(raw),base);
 const scope={...ref,application,deployment,reviewDigest,original};
 await invoke('coverage',{...scope,reviewDigest:'stale'},true);
 const coverage=await invoke('coverage',scope);
 assert.equal(coverage.count,1);
 assert.equal(coverage.matches[0].rule.enabled,false);
 assert.deepEqual((await invoke('history',ref)).versions,[]);
 const {versions}=await invoke('checkpoint',ref);
 assert.equal(versions.length,1);
 assert.deepEqual((await invoke('history',ref)).versions,versions);
 function preview(output,expected){
  assert.match(output.writeHold,/disabled/);
  assert.equal(output.ticket,undefined);
  assert.equal(output.until,undefined);
  assert.deepEqual(JSON.parse(output.preview),expected);
 }
 await invoke('create_preview',{id,raw},true);
 preview(await invoke('create_preview',{id,raw:JSON.stringify(creation)}),creation);
 const update={...ref,original,raw:JSON.stringify(changed)};
 preview(await invoke('update_preview',update),changed);
 await mutate('drift');
 await invoke('update_preview',update,true);
 const restore={...ref,version:versions[0].id};
 const reviewed=await invoke('update_preview',restore);
 assert.equal(reviewed.restore,true);
 preview(reviewed,base);
 await mutate('attach');
 await invoke('update_preview',restore,true);
 await invoke('checkpoint',ref,true);
 assert.equal((await invoke('disconnect',{id})).ok,true);
 await invoke('list',{id},true);
 assert.deepEqual((await invoke('forget',{id})).sources,[]);
 assert.deepEqual(JSON.parse(readFileSync(join(dir,'studio.json'))).sources,[]);
 assert.deepEqual([...passed].sort(),registry.sort());
});
