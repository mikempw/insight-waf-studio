// One pre-authenticated private stdio pair per deployment. The controller
// owns the peer and its lifetime. Never accept a URL or command from the UI.
import {isDeepStrictEqual} from 'node:util';
import {readinessScope,plainRecord} from './rc47-readiness.mjs';
import {deploymentSession,isolatedSession} from './rc88-deployment-session.mjs';

const protocolVersion='2025-11-25',prefix='bigip_deployment_pool_';
const check=ok=>{if(!ok)throw Error('Deployment MCP contract refused')};
const digest={type:'string',pattern:'^[0-9a-f]{64}$'};
export function poolTools(){
 const common={scope:digest,epoch:digest,adapter:digest,session:digest,
  target:{type:'string',maxLength:127},requestId:{type:'string',maxLength:127},
  seq:{type:'integer',minimum:1}};
 return ['inspect','probe','apply','inverse'].map(op=>{
  const properties={...common,op:{type:'string',const:op}};
  if(op==='probe')Object.assign(properties,{phase:{type:'string',enum:['baseline','changed','restored']},
   required:{type:'integer',minimum:1,maximum:10000},servicePlan:digest});
  if(op==='apply'||op==='inverse')Object.assign(properties,{expected:digest,change:digest});
  return {name:prefix+op,inputSchema:{type:'object',properties,required:Object.keys(properties),additionalProperties:false}};
 });
}

export function openPoolMcp(plan,epoch,peer){return connect(plan,epoch,peer,false)}
export function openPoolTrialMcp(plan,epoch,peer){return connect(plan,epoch,peer,true)}

export function openIsolatedPool(plan,epoch,peer){return connect(plan,epoch,peer,true,true)}
async function connect(plan,epoch,peer,trial,isolated=false){
 check(readinessScope(plan)&&typeof epoch==='string'&&/^[a-f0-9]{64}$/.test(epoch));
 const p=Object.freeze({...plan});
 const {stdin:input,stdout:output}=peer;
 check(input?.writable&&output?.readable&&output.readableEncoding==null);
 let closed=false,serial=0,pending;
 const fail=()=>Error('Deployment MCP session unavailable');
 function close(){
  if(closed)return;
  closed=true;
  if(pending){
   clearTimeout(pending.timer);
   pending.reject(fail());
   pending=null;
  }
  input.destroy();output.destroy();
 }
 for(const s of [input,output]){s.on('error',close);s.once('close',close)}
 output.once('end',close);
 output.on('data',chunk=>{
  try{
   check(!closed&&pending&&Buffer.isBuffer(chunk)&&pending.used+chunk.length<=65536);
   const frame=pending;
   chunk.copy(frame.bytes,frame.used);
   frame.used+=chunk.length;
   const newline=chunk.indexOf(10);
   if(newline<0)return;
   check(newline===chunk.length-1);
   const reply=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(frame.bytes.subarray(0,frame.used)));
   check(plainRecord(reply)&&Object.keys(reply).length===3&&reply.jsonrpc==='2.0'&&
    reply.id===frame.id&&plainRecord(reply.result));
   clearTimeout(frame.timer);pending=null;
   frame.resolve(reply.result);
  }catch{close()}
 });
 function send(message){
  check(!closed&&input.writable);
  input.write(JSON.stringify({jsonrpc:'2.0',...message})+'\n');
 }
 function request(method,params,limit=10000){
  check(!closed&&!pending);
  return new Promise((resolve,reject)=>{
   const id=++serial;
   pending={id,resolve,reject,bytes:Buffer.alloc(65536),used:0,timer:setTimeout(close,limit)};
   try{send({id,method,params})}catch{close()}
  });
 }
 try{
  const init=await request('initialize',{protocolVersion,capabilities:{},clientInfo:{name:isolated?'studio-isolated':trial?'studio-rehearsal':'studio-deployment',version:'88'}});
  check(init.protocolVersion===protocolVersion&&init.serverInfo?.name===(isolated?'studio-pool-isolated':trial?'studio-pool-rehearsal':'studio-pool-deployment')&&
   init.serverInfo.version==='88'&&init.capabilities?.tools?.listChanged===false);
  send({method:'notifications/initialized',params:{}});
  const list=await request('tools/list',{});
  const tools=poolTools();
  check(!closed&&isDeepStrictEqual(list,{tools}));
  const session=(isolated?isolatedSession:deploymentSession)(p,{async call(name,args){
   check(tools.some(tool=>tool.name===name)&&name===prefix+args.op);
   const edit=args.op==='apply'||args.op==='inverse';
   const result=await request('tools/call',{name,arguments:args},edit?120000:30000);
   check(!closed&&result.isError===false&&Array.isArray(result.content)&&result.content.length===1);
   const [body]=result.content;
   check(plainRecord(body)&&body.type==='text'&&typeof body.text==='string'&&
    Object.keys(body).length===2&&Object.keys(result).length===2);
   return JSON.parse(body.text);
  }},epoch);
  return Object.freeze({...session,close(){session.close();close()}});
 }catch{close();throw fail()}
}
