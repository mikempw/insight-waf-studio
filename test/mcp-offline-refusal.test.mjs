// Synthetic proposals only. Use Studio's default offline-only stdio configuration.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {runInNewContext} from 'node:vm';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {nativePath} from '../lib/plan-runtime.mjs';

const base='sys global-settings { hostname sandbox.invalid }\n';
const change='create ltm node /Common/shop-node address 192.0.2.12';
const edit='modify ltm node /Common/shop-node connection-limit 20';
const target='17.5.1.6';
const requiresEngine={skip:!existsSync(nativePath)&&'Requires the packaged native reviewer'};

async function open(t){
 const client=new Client({name:'offline-refusal-qa',version:'1.0.0'});
 t.after(()=>client.close());
 const entry=fileURLToPath(new URL('../studio-mcp.mjs',import.meta.url));
 await client.connect(new StdioClientTransport({command:process.execPath,args:[entry],env:{},stderr:'pipe'}));
 return args=>client.callTool({name:'studio_offline_verify',arguments:args});
}

function refuse(result,code){
 assert.deepEqual(result,{isError:true,content:[{type:'text',text:code+'. Check Studio status before retrying.'}]});
}

test('offline stdio rejects invalid arguments separately from unsupported tasks and syntax',async t=>{
 const verify=await open(t);
 for(const args of [{change},{base},{base,change:''},{base,change:42},{base:null,change},
  {base,change:'x'.repeat(32001)},{base,change,rollback:''},{base,change,strict:false},
  {base,change,target},{base,change,deploymentApproved:true}]){
  await assert.rejects(verify(args),{code:-32602});
 }
 if(existsSync(nativePath)){
  refuse(await verify({base,change:'create ilx workspace /Common/outside'}),'UNSUPPORTED_TASK');
  refuse(await verify({base,change:change+' # unexpected'}),'UNSUPPORTED_SYNTAX');
 }
});

async function compare(args,status,code){
 const {base,change,rollback}=args;
 const input=JSON.stringify({operation:'verify',mode:'transaction',strict:true,target,...args});
 const native=spawnSync(nativePath,['review','-'],{env:{},input,windowsHide:true,timeout:20000});
 assert.ifError(native.error);
 assert.equal(native.status,{FAIL:1,REVIEW:2,ERROR:3}[status]);
 const report=JSON.parse(native.stdout);
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.report=structuredClone(r)};
 runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
 const supplied=Object.hasOwn(args,'rollback');
 await worker.onmessage({data:{base,change,network:'',strict:true,mode:supplied?8:7,
  target:supplied?target+'\n'+rollback:target}});
 assert.deepEqual(worker.report,report);
 assert.equal(report.status,status);
 assert.ok(report.findings.some(f=>f.code===code));
 assert.notEqual(report.rollback_gate?.verified,true);
 assert.notEqual(report.native_verified,true);
 if(report.change_report)assert.equal(report.change_report.decision,'BLOCK');
}

test('offline stdio reports only a bounded refusal for matching native and worker ERROR, FAIL and REVIEW results',
 requiresEngine,async t=>{
 const verify=await open(t);
 for(const [args,status,code] of [
  [{base:base+'ltm node /Common/unfinished { address 192.0.2.99\n',change},'ERROR','INPUT'],
  [{base,change:edit},'FAIL','TRANSACTION'],
  [{base:base+'ltm node /Common/shop-node { address 192.0.2.12 }\n',change:edit},'FAIL','ROLLBACK_REQUIRED'],
  [{base,change:'create ltm pool /Common/shop members add { /Common/shop-node:8080 { } }'},'REVIEW','UNRESOLVED']
 ]){
  await compare(args,status,code);
  refuse(await verify(args),'RUST_'+code);
 }
 // A subsequent valid request in the same session must use its own inverse.
 const next=await verify({base,change});
 assert.equal(next.isError,false);
 assert.equal(next.structuredContent.undo,'delete ltm node /Common/shop-node');
 assert.equal(next.structuredContent.deploymentApproved,false);
});

test('an explicitly empty or wrong-object inverse cannot fall back to automatic undo',requiresEngine,async()=>{
 await compare({base,change,rollback:''},'ERROR','INPUT');
 await compare({base,change,rollback:'delete ltm node /Common/other'},'FAIL','ROLLBACK_INCOMPLETE');
});
