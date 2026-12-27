// A session is scoped by the controller, never by JSON-RPC parameters.
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {Server} from '@modelcontextprotocol/sdk/server/index.js';
import {InMemoryTransport} from '@modelcontextprotocol/sdk/inMemory.js';
import {CallToolRequestSchema,ListToolsRequestSchema,McpError,ErrorCode} from '@modelcontextprotocol/sdk/types.js';
import Ajv from 'ajv';
import metadata from '../package.json' with {type:'json'};

const validator=new Ajv({strict:true,ownProperties:true,addUsedSchema:false});
const version=metadata.version;
export function tool(name,description,properties={},required=Object.keys(properties),readOnlyHint=false){
 const inputSchema={type:'object',properties,required,additionalProperties:false};
 const valid=validator.compile(inputSchema);
 const definition={name,description,inputSchema,annotations:{readOnlyHint}};
 return {definition,valid};
}
function invalid(){throw new McpError(ErrorCode.InvalidParams,'Unknown tool or invalid arguments.')}
export function toolServer(name,tools,invoke,describe=()=> 'Operation failed. Check Studio status before retrying.'){
 const allowed=new Map(tools.map(t=>[t.definition.name,t]));
 if(!tools.length||allowed.size!==tools.length)throw Error('MCP_TOOLS');
 const server=new Server({name,version},{capabilities:{tools:{listChanged:false}}});
 let ready=false,busy=false;
 server.oninitialized=()=>{ready=!!server.getClientVersion()};
 function requireReady(){
  if(!ready)throw new McpError(-32002,'Initialize the session first.');
 }
 server.setRequestHandler(ListToolsRequestSchema,({params})=>{
  requireReady();
  if(params?.cursor!==undefined)invalid();
  return {tools:tools.map(t=>t.definition)};
 });
 server.setRequestHandler(CallToolRequestSchema,async({params},{signal})=>{
  requireReady();
  const entry=allowed.get(params.name),args=params.arguments??{};
  if(!entry||params.task!==undefined||!entry.valid(args))invalid();
  if(busy||signal.aborted)throw new McpError(-32001,'Operation unavailable.');
  busy=true;
  try{
   const result=await invoke(params.name,args,signal);
   const text=JSON.stringify(result);
   return {content:[{type:'text',text}],structuredContent:JSON.parse(text),isError:false};
  }catch(e){
   return {isError:true,content:[{type:'text',text:describe(e)}]};
  }finally{busy=false}
 });
 return server;
}

// One authorized call per private transport. Retain the original domain
// error locally for the HTTP error filter. Never serialize exception details.
export async function localCall(entry,args,invoke){
 const [a,b]=InMemoryTransport.createLinkedPair();
 const client=new Client({name:'studio',version});
 let failure,pending;
 const server=toolServer('studio-controller',[entry],async(name,input)=>{
  try{return await (pending=Promise.resolve().then(()=>invoke(input)))}
  catch(e){failure=e;throw e}
 });
 try{
  await server.connect(b);
  await client.connect(a);
  const {tools}=await client.listTools();
  if(tools.length!==1||tools[0].name!==entry.definition.name)throw Error('MCP_SCOPE');
  const result=await client.callTool({name:tools[0].name,arguments:args},undefined,{timeout:900000});
  if(result.isError)throw failure??Error('MCP_OPERATION');
  return result.structuredContent;
 }finally{
  // A transport error cannot release the journal lock during a commit.
  if(pending)await pending.catch(()=>{});
  await client.close();
  await server.close();
 }
}
