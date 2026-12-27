import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdtempSync,readFileSync,rmSync,writeFileSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {actions,runAction,deviceAction} from '../lib/action-tools.mjs';
import {operation} from '../access.mjs';
import {nativePath} from '../lib/plan-runtime.mjs';

const launch=fileURLToPath(new URL('../studio-mcp.mjs',import.meta.url));
const receipt='c'.repeat(64);
async function open(t,env={},file=launch){
 const client=new Client({name:'qa',version:'1'});
 t.after(()=>client.close());
 await client.connect(new StdioClientTransport({command:process.execPath,args:[file],env,stderr:'pipe'}));
 assert.ok(client.getServerCapabilities().tools);
 await client.ping();
 return client;
}
test('all active Studio BIG-IP operations have closed MCP schemas and traverse SDK discovery and call',async()=>{
 const routes=readFileSync(new URL('../access.mjs',import.meta.url),'utf8').split('export function operation')[0];
 for(const [,op] of routes.matchAll(/'([\w/-]+)'/g)){
  if(deviceAction(op)&&operation('/api/'+op)===op&&!op.endsWith('-inactive'))assert.ok(actions.has(op),op);
 }
 assert.equal(new Set([...actions.values()].map(t=>t.definition.name)).size,40);
 for(const [op,{definition,valid}] of actions){
  assert.equal(operation('/api/'+op),op);
  assert.ok(deviceAction(op));
  const {properties,required,additionalProperties}=definition.inputSchema;
  assert.equal(additionalProperties,false);
  const input=Object.fromEntries(required.map(k=>{
   const f=properties[k];
   return [k,f.enum?.[0]??(k==='receipt'?receipt:f.type==='array'?['test']:f.type==='string'?'test':5)];
  }));
  assert.ok(valid(input),op);
  assert.deepEqual(await runAction(op,input,async args=>({op,args})),{op,args:input});
  await assert.rejects(runAction(op,{...input,approved:true},assert.fail),/Invalid fields/);
 }
 for(const op of ['bigip/update-inactive','bigip/create-inactive','deployment/exec','sandbox/shell'])
  await assert.rejects(runAction(op,{},assert.fail),/Unsupported/);
 const connection={id:'test',password:'private',user:'test',token:'secret'};
 assert.equal(actions.get('bigip/connect').valid(connection),false);
 await runAction('bigip/connect',connection,b=>{assert.deepEqual(b,connection);return {ok:true}});
});
test('standard stdio client discovers only offline verification by default',async t=>{
 const client=await open(t);
 assert.deepEqual((await client.listTools()).tools.map(t=>t.name),['studio_offline_verify']);
 await assert.rejects(client.callTool({name:'studio_plan_deploy',arguments:{receipt}}),{code:-32602});
 if(!existsSync(nativePath))return;
 const verify=change=>client.callTool({name:'studio_offline_verify',arguments:{base:'sys global-settings { hostname sandbox.invalid }\n',change}});
 const result=await verify('create ltm node /Common/shop-node address 192.0.2.12');
 assert.equal(result.isError,false,result.content[0].text);
 assert.equal(result.structuredContent.undo,'delete ltm node /Common/shop-node');
 assert.equal(result.structuredContent.deploymentApproved,false);
 assert.equal((await verify('create cli transaction')).isError,true);
});
test('stdio lab discovery and bad parameters fail before accessing a VE',async t=>{
 const client=await open(t,{STUDIO_VERIFY_VE:'no'},fileURLToPath(new URL('../lab-mcp.mjs',import.meta.url)));
 const list=(await client.listTools()).tools;
 assert.equal(list.length,2);
 await assert.rejects(client.callTool({name:list[1].name,arguments:{approved:true}}),{code:-32602});
 assert.equal((await client.callTool({name:list[0].name,arguments:{}})).isError,true);
});
test('stdio forwards only allowed operations to a loopback controller and pins writes to a reviewed receipt',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'mcp-test-')),file=join(dir,'token');
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 writeFileSync(file,'test-token'.repeat(4),{mode:0o600});
 const calls=[],session='d'.repeat(64);
 const controller=createServer(async(req,res)=>{
  let body='';
  for await(const chunk of req)body+=chunk;
  const op=req.url.slice(5);
  assert.equal(req.headers.origin,'http://'+req.headers.host);
  assert.equal(req.headers.authorization,op==='session'?'Bearer '+'test-token'.repeat(4):undefined);
  assert.equal(req.headers['x-studio-session'],op==='session'?undefined:session);
  calls.push([op,JSON.parse(body)]);
  if(op==='deployment/review'){res.writeHead(400);return res.end('sensitive failure')}
  res.end(JSON.stringify(op==='session'?{session}:op==='deployment/deploy'?
   {status:'RETAINED',receipt,change:'proposal',undo:'inverse'}:{status:'RESTORED',receipt}));
 });
 await new Promise(r=>controller.listen(0,'127.0.0.1',r));
 t.after(()=>controller.close());
 const client=await open(t,{STUDIO_MCP_TOKEN_FILE:file,STUDIO_MCP_PORT:String(controller.address().port),
  STUDIO_MCP_TOOLS:'studio_plan_review,studio_plan_deploy,studio_plan_rollback',STUDIO_MCP_RECEIPT:receipt});
 const call=(verb,args)=>client.callTool({name:'studio_plan_'+verb,arguments:args});
 assert.equal((await client.listTools()).tools.length,4);
 await assert.rejects(call('status',{}),{code:-32602});
 await assert.rejects(call('deploy',{receipt,host:'other'}),{code:-32602});
 assert.equal((await call('deploy',{receipt:'f'.repeat(64)})).isError,true);
 const result=await call('review',{change:'proposal'});
 assert.equal(result.isError,true);
 assert.doesNotMatch(JSON.stringify(result),/sensitive|test-token/);
 assert.equal((await call('deploy',{receipt})).structuredContent.status,'RETAINED');
 assert.equal((await call('rollback',{receipt})).structuredContent.status,'RESTORED');
 await client.close();
 assert.deepEqual(calls,[['session',{}],['deployment/review',{change:'proposal'}],
  ['deployment/deploy',{receipt}],['deployment/rollback',{receipt}],['logout',{}]]);
});
