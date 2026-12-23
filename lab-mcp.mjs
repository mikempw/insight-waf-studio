import metadata from './package.json' with {type:'json'};
// Private, one-client MCP stdio transport. The parent binds this process to
// one authenticated Studio session. Credentials come exclusively from WSL.
import {createInterface} from 'node:readline';
import {trustedLab} from './trusted.mjs';
const lab=trustedLab(process.env,()=>!process.stdin.destroyed);
const tools=[
  {name:'bigip_lab_inspect',description:'Inspect the pinned standalone VE and return a scoped LTM export to this Studio session.',inputSchema:{type:'object',properties:{},additionalProperties:false}},
  {name:'bigip_lab_validate_transaction',description:'Check a bounded transaction and its combined generated inverse on the pinned lab with validate-only. Requires a current inspection and operator confirmation.',inputSchema:{type:'object',properties:{id:{type:'string'},confirm:{type:'string'},change:{type:'string',maxLength:32768}},required:['id','confirm','change'],additionalProperties:false}}
];
let phase=0;
function output(id,body){process.stdout.write(JSON.stringify({jsonrpc:'2.0',id,...body})+'\n')}
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
  let q;
  try{if(Buffer.byteLength(line)>131072)throw Error();q=JSON.parse(line)}
  catch{output(null,{error:{code:-32700,message:'Invalid message'}});continue}
  const id=q?.id,fail=(code,message)=>output(id??null,{error:{code,message}});
  if(q?.jsonrpc!=='2.0'||typeof q.method!=='string'){fail(-32600,'Invalid request');continue}
  const p=q.params??{};
  if(id===undefined){
    if(phase===1&&q.method==='notifications/initialized')phase=2;
    continue;
  }
  if(!Number.isSafeInteger(id)&&typeof id!=='string'){fail(-32600,'Invalid id');continue}
  if(q.method==='ping'){output(id,{result:{}});continue}
  if(q.method==='initialize'&&!phase&&p.protocolVersion==='2025-11-25'){
    phase=1;
    output(id,{result:{protocolVersion:p.protocolVersion,capabilities:{tools:{listChanged:false}},serverInfo:{name:'studio-lab',version:metadata.version}}});continue;
  }
  if(phase!==2){fail(-32002,'Initialize the session first');continue}
  if(q.method==='tools/list'){output(id,{result:{tools}});continue}
  if(q.method!=='tools/call'){fail(-32601,'Unknown method');continue}
  const tool=tools.find(x=>x.name===p.name),args=p.arguments??{};
  if(!tool||!args||typeof args!=='object'||Array.isArray(args)){fail(-32602,'Unknown tool or invalid arguments');continue}
  try{
    const data=await lab.action(tool===tools[0]?'inspect':'compare',args,'local');
    output(id,{result:{content:[{type:'text',text:JSON.stringify(data)}],isError:false}});
  }catch(e){output(id,{result:{content:[{type:'text',text:e.code?'Local lab operation failed. Inspect the VE.':e.message}],isError:true}})}
}
lab.discard('local');
