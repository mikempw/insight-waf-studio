// Only synthetic transports and a loopback HTTP controller are used.
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {setImmediate as tick} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {InMemoryTransport} from '@modelcontextprotocol/sdk/inMemory.js';
import {ErrorCode,LATEST_PROTOCOL_VERSION} from '@modelcontextprotocol/sdk/types.js';
import {actions} from '../lib/action-tools.mjs';
import {toolServer} from '../lib/studio-mcp.mjs';

const info={name:'studio-lifecycle-tests',version:'1'};
const entry=actions.get('deployment/status'),name=entry.definition.name;
test('the SDK server waits for the initialized notification, negotiates protocol and rejects pagination',async t=>{
 const [peer,transport]=InMemoryTransport.createLinkedPair(),frames=[];
 const server=toolServer('fixture',[entry],assert.fail);
 peer.onmessage=message=>frames.push(message);
 await server.connect(transport);
 await peer.start();
 t.after(()=>peer.close());
 let id=0;
 async function request(method,params={}){
  await peer.send({jsonrpc:'2.0',id:++id,method,params});
  await tick();
  assert.equal(frames.length,1);
  assert.equal(frames[0].id,id);
  return frames.pop();
 }
 const initialized=()=>peer.send({jsonrpc:'2.0',method:'notifications/initialized'});
 assert.deepEqual((await request('ping')).result,{});
 await initialized();
 assert.equal((await request('tools/list')).error.code,-32002);
 const {result}=await request('initialize',{protocolVersion:'unsupported',capabilities:{},clientInfo:info});
 assert.equal(result.protocolVersion,LATEST_PROTOCOL_VERSION);
 assert.deepEqual(result.capabilities.tools,{listChanged:false});
 assert.equal((await request('tools/call',{name,arguments:{}})).error.code,-32002);
 await initialized();
 assert.equal((await request('tools/list',{cursor:'unissued'})).error.code,ErrorCode.InvalidParams);
 assert.equal((await request('unavailable/method')).error.code,ErrorCode.MethodNotFound);
 assert.deepEqual((await request('tools/list')).result.tools.map(t=>t.name),[name]);
});

test('cancellation signals the operation but never admits another call until it settles',{timeout:10000},async t=>{
 const [peer,transport]=InMemoryTransport.createLinkedPair();
 const entered=Promise.withResolvers(),release=Promise.withResolvers(),aborted=Promise.withResolvers();
 let calls=0;
 const server=toolServer('fixture',[entry],async(_name,_args,signal)=>{
  if(++calls===1){
   signal.addEventListener('abort',aborted.resolve,{once:true});
   entered.resolve();
   await release.promise;
   throw Error('private-operation-detail');
  }
  if(calls===2)throw Error('private-operation-detail');
  return {status:'AVAILABLE'};
 });
 const client=new Client(info);
 t.after(async()=>{release.resolve();await client.close()});
 await server.connect(transport);
 await client.connect(peer);
 const call=options=>client.callTool({name,arguments:{}},undefined,options);
 const controller=new AbortController();
 const pending=assert.rejects(call({signal:controller.signal}),{code:ErrorCode.RequestTimeout});
 await entered.promise;
 controller.abort();
 await Promise.all([pending,aborted.promise]);
 await client.ping();
 await assert.rejects(call(),{code:-32001});
 assert.equal(calls,1);
 release.resolve();
 await tick();
 const failure=await call();
 assert.equal(failure.isError,true);
 assert.doesNotMatch(JSON.stringify(failure),/private-operation-detail/);
 const result=await call();
 assert.equal(result.isError,false);
 assert.deepEqual(result.structuredContent,{status:'AVAILABLE'});
 assert.deepEqual(JSON.parse(result.content[0].text),result.structuredContent);
 assert.equal(calls,3);
});

test('stdio returns only action-specific confirmed controller results and never retries a failed request',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'studio-mcp-response-')),file=join(dir,'token');
 const receipt=randomBytes(32).toString('hex'),other=randomBytes(32).toString('hex');
 writeFileSync(file,randomBytes(32).toString('hex'),{mode:0o600});
 const client=new Client(info),requests=[];
 let response;
 const controller=createServer(async(req,res)=>{
  let body='';
  for await(const chunk of req)body+=chunk;
  if(req.url==='/api/session')return res.end(JSON.stringify({session:randomBytes(32).toString('hex')}));
  if(req.url==='/api/logout')return res.end('{"ok":true}');
  requests.push({path:req.url,body:body&&JSON.parse(body)});
  if(typeof response==='function')return response(res);
  res.end(JSON.stringify(response));
 });
 t.after(async()=>{
  await client.close();
  await new Promise(resolve=>controller.close(resolve));
  rmSync(dir,{recursive:true,force:true});
 });
 await new Promise(resolve=>controller.listen(0,'127.0.0.1',resolve));
 const ops=['enroll','status','review','deploy','rollback'];
 const tool=op=>actions.get('deployment/'+op).definition.name;
 await client.connect(new StdioClientTransport({
  command:process.execPath,args:[fileURLToPath(new URL('../studio-mcp.mjs',import.meta.url))],stderr:'pipe',
  env:{STUDIO_MCP_TOKEN_FILE:file,STUDIO_MCP_PORT:String(controller.address().port),
   STUDIO_MCP_TOOLS:ops.map(tool).join(','),STUDIO_MCP_RECEIPT:receipt}
 }));
 const world={management:'192.0.2.110',service:'192.0.2.120',probeChanges:false};
 const change='modify ltm node /Common/qa connection-limit 11';
 const undo='modify ltm node /Common/qa connection-limit 10';
 const enroll={management:world.management,service:world.service,user:'qa',before:other,after:other,
  hostKey:'ssh-ed25519 '+Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020','hex'),Buffer.alloc(32,7)]).toString('base64')};
 const args={enroll,status:{},review:{change},deploy:{receipt},rollback:{receipt}};
 const retained={...world,status:'RETAINED',receipt,change,undo};
 const reviewed={...retained,status:'REVIEWED',risks:[{code:'NODE_LIMIT',reason:'Check member capacity.'}],decision:'REVIEW'};
 const restored={...world,status:'RESTORED',receipt};
 async function run(op,body,success=false){
  response=body;
  const n=requests.length;
  const result=await client.callTool({name:tool(op),arguments:args[op]});
  assert.deepEqual(requests.slice(n),[{path:'/api/deployment/'+op,body:args[op]}]);
  assert.equal(result.isError,!success,op+' '+(body?.status??'unconfirmed'));
  if(success){
   assert.deepEqual(result.structuredContent,body);
   assert.deepEqual(JSON.parse(result.content[0].text),body);
  }else{
   assert.equal(result.structuredContent,undefined);
   assert.doesNotMatch(JSON.stringify(result),/private-response|192\.0\.2\.|connection-limit/);
  }
 }
 await run('enroll',{status:'ENROLLED',management:world.management},true);
 await run('enroll',{status:'ENROLLED',management:world.service});
 for(const body of [{status:'SETUP'},{...world,status:'AVAILABLE'},retained,
  {...retained,status:'DISPATCHING'},{...retained,status:'RESTORING'}])await run('status',body,true);
 for(const body of [{status:'RESTORED'}, {...retained,receipt:'bad'}, {...retained,undo:''}])await run('status',body);
 await run('review',reviewed,true);
 await run('review',{...reviewed,decision:'READY_FOR_REVIEW',risks:[]},true);
 for(const patch of [{status:'SETUP'},{receipt:null},{change:undo},{undo:''},{decision:'BLOCK'},
  {risks:[{code:5,reason:'private-response'}]},{risks:[{code:'LIMIT',reason:false}]},{risks:null}])
  await run('review',{...reviewed,...patch});
 await run('deploy',retained,true);
 await run('rollback',restored,true);
 for(const [op,valid,wrong] of [['deploy',retained,restored],['rollback',restored,retained]]){
  for(const bad of [{},{status:'FAILED'},wrong,{...valid,receipt:other},{...valid,receipt:undefined},
   {...valid,extra:'private-response'},{...valid,probeChanges:'true'}])await run(op,bad);
 }
 await run('deploy',{...retained,undo:''});
 await run('deploy',{...world,status:'RECOVERED_FAILURE',reason:'SERVICE'});
 await run('deploy',res=>res.end('{"message":"private-response"'));
 await run('deploy',res=>res.destroy());
 await run('deploy',res=>{res.writeHead(307,{location:'/forbidden'});res.end('private-response')});
 await run('status',{...world,status:'AVAILABLE'},true);
});
