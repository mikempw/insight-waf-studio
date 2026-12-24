import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {openPoolMcp,poolTools} from '../lib/rc88-deployment-mcp.mjs';

const plan={requestId:'change-1',target:'fixture',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,profile:'a'.repeat(64),
 baseline:'b'.repeat(64),expected:'c'.repeat(64),proposal:'d'.repeat(64),inverse:'e'.repeat(64),
 postProfile:'f'.repeat(64),servicePlan:'1'.repeat(64),adapter:'2'.repeat(64)};
const epoch='3'.repeat(64);
const hello={protocolVersion:'2025-11-25',serverInfo:{name:'studio-pool-deployment',version:'88'},
 capabilities:{tools:{listChanged:false}}};

// A real child process with no appliance transport, credentials or disk state.
const fixture=`
import {createInterface} from 'node:readline';
const plan=${JSON.stringify(plan)}, tools=${JSON.stringify(poolTools())};
let initialized=false,running=plan.baseline,session,seq=0;
for await(const line of createInterface({input:process.stdin})){
 const {jsonrpc,id,method,params}=JSON.parse(line);
 if(jsonrpc!=='2.0')process.exit(1);
 let result;
 if(method==='initialize')result=${JSON.stringify(hello)};
 else if(method==='notifications/initialized'){initialized=true;continue}
 else if(!initialized)process.exit(2);
 else if(method==='tools/list')result={tools};
 else{
  const a=params.arguments;
  session??=a.session;
  if(method!=='tools/call'||a.session!==session||a.seq!==++seq||
    params.name!=='bigip_deployment_pool_'+a.op||a.target!==plan.target||
    Object.keys(a).sort().join()!==tools.find(t=>t.name===params.name).inputSchema.required.slice().sort().join())process.exit(3);
  const r={...a,exclusive:true};
  if(a.op==='inspect')Object.assign(r,{running,ha:plan.ha,version:plan.version,build:plan.build,active:true,
   ready:true,settled:true,license:'VERIFIED',profile:running===plan.baseline?plan.profile:plan.postProfile});
  else if(a.op==='probe')Object.assign(r,{status:'PASS',passed:2,failedAttempts:0});
  else{
   const apply=a.op==='apply';
   if(a.expected!==running||a.change!==(apply?plan.proposal:plan.inverse))process.exit(4);
   running=apply?plan.expected:plan.baseline;
   r.status='CONFIRMED';
  }
  result={isError:process.argv[1]==='lost'&&a.op==='apply',content:[{type:'text',text:JSON.stringify(r)}]};
 }
 const reply=JSON.stringify({jsonrpc,id,result});
 process.stdout.write(reply.slice(0,11));
 process.stdout.write(reply.slice(11)+'\\n');
}`;
for(const mode of ['confirmed','lost'])test('pool MCP stdio and conditional recovery / '+mode,{timeout:10000},async t=>{
 const child=spawn(process.execPath,['--input-type=module','-e',fixture,mode],{env:{},stdio:['pipe','pipe','ignore']});
 const ended=once(child,'exit');
 t.after(()=>{if(child.exitCode===null)child.kill()});
 const s=await openPoolMcp(plan,epoch,child);
 assert.equal(await s.inspect(),plan.baseline);
 assert.equal(await s.probe('baseline'),true);
 assert.equal(await s.inspect(),plan.baseline);
 if(mode==='lost')await assert.rejects(s.apply());
 else assert.equal(await s.apply(),true);
 assert.equal(await s.inspect(),plan.expected);
 if(mode==='confirmed')assert.equal(await s.probe('changed'),true);
 assert.equal(await s.inspect(),plan.expected);
 assert.equal(await s.inverse(),true);
 assert.equal(await s.inspect(),plan.baseline);
 assert.equal(await s.probe('restored'),true);
 assert.equal(await s.inspect(),plan.baseline);
 s.close();
 assert.equal((await ended)[0],0);
});

for(const fault of ['id','version','peer','mutable','extra','schema','payload','utf8','duplicate','eof']){
 test('reject untrusted MCP exchange / '+fault,{timeout:2000},async()=>{
  const stdin=new PassThrough(),stdout=new PassThrough();
  let sent=0;
  stdin.on('data',chunk=>{
   const {id,method}=JSON.parse(chunk);
   if(!id)return;
   if(method==='tools/call')sent++;
   const result=method==='initialize'?structuredClone(hello):{tools:poolTools()};
   if(method==='initialize'){
    if(fault==='version')result.protocolVersion='wrong';
    if(fault==='peer')result.serverInfo.name='other';
    if(fault==='mutable')result.capabilities.tools.listChanged=true;
   }else{
    if(fault==='extra')result.tools.push(result.tools[0]);
    if(fault==='schema')result.tools[0].inputSchema.additionalProperties=true;
   }
   const line=JSON.stringify({jsonrpc:'2.0',id:fault==='id'?id+1:id,result})+'\n';
   if(fault==='eof')stdout.end();
   else stdout.write(fault==='payload'?Buffer.alloc(65537):fault==='utf8'?Buffer.from([255,10]):fault==='duplicate'?line+line:line);
  });
  await assert.rejects(openPoolMcp(plan,epoch,{stdin,stdout}),/unavailable/);
  assert.equal(sent,0);
  assert.ok(stdin.destroyed&&stdout.destroyed);
 });
}
