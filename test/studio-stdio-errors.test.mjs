import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import {createInterface} from 'node:readline';
import {InMemoryTransport} from '@modelcontextprotocol/sdk/inMemory.js';
import {toolServer,tool} from '../lib/studio-mcp.mjs';

for(const entry of ['studio-mcp.mjs','lab-mcp.mjs'])test(entry+' rejects malformed calls before dispatch and stays synchronized',{timeout:30000},async t=>{
 const script=fileURLToPath(new URL('../'+entry,import.meta.url));
 const child=spawn(process.execPath,[script],{env:{...process.env,STUDIO_MCP_TOOLS:undefined,
  STUDIO_VERIFY_VE:'no'},stdio:['pipe','pipe','pipe'],windowsHide:true});
 const closed=once(child,'close');
 t.after(()=>{child.stdin.end();if(child.exitCode===null)child.kill()});
 child.stderr.resume();
 const reader=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 let id=0;
 const frame=(method,params,requestId)=>child.stdin.write(JSON.stringify({jsonrpc:'2.0',method,params,id:requestId})+'\n');
 const request=async(method,params)=>{
  frame(method,params,++id);
  const result=JSON.parse((await reader.next()).value);
  assert.equal(result.id,id);
  assert.equal(result.jsonrpc,'2.0');
  assert.doesNotMatch(JSON.stringify(result),/private-value-here/);
  return result;
 };
 const init={clientInfo:{name:'qa',version:'1'},capabilities:{},protocolVersion:'2025-11-25'};
 frame('notifications/initialized');
 assert.equal((await request('tools/list')).error.code,-32002);
 assert.equal((await request('initialize',{})).error.code,-32602);
 assert.equal((await request('initialize',init)).result.protocolVersion,init.protocolVersion);
 assert.equal((await request('tools/list')).error.code,-32002);
 frame('notifications/initialized');
 const {tools}=(await request('tools/list')).result;
 assert.equal((await request('initialize',init)).error.code,-32600);
 for(const params of [{name:undefined},{name:1},{arguments:1},{arguments:null},{arguments:[]},
  {task:{}},{task:{ttl:200}},{arguments:{unexpected:'private-value-here'}}]){
  const result=await request('tools/call',{name:tools[0].name,...params});
  assert.equal(result.error?.code,-32602);
 }
 assert.deepEqual((await request('tools/list')).result.tools,tools);
 child.stdin.end();
 assert.equal((await closed)[0],0);
 assert.equal((await reader.next()).done,true);
});

test('a closed MCP server never carries initialization to another client',async()=>{
 const server=toolServer('qa',[tool('status','test')],assert.fail);
 const [,first]=InMemoryTransport.createLinkedPair(),[,second]=InMemoryTransport.createLinkedPair();
 await server.connect(first);
 await server.close();
 await assert.rejects(server.connect(second),/MCP_SESSION_CLOSED/);
});
