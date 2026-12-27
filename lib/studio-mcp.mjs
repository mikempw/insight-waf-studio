// A session is scoped by the controller, never by JSON-RPC parameters.
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {Server} from '@modelcontextprotocol/sdk/server/index.js';
import {InMemoryTransport} from '@modelcontextprotocol/sdk/inMemory.js';
import {InitializeRequestSchema,InitializedNotificationSchema,CallToolRequestSchema,ListToolsRequestSchema,McpError,ErrorCode} from '@modelcontextprotocol/sdk/types.js';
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
// The SDK owns framing, capability negotiation and dispatch. Validate
// malformed request parameters before SDK handler parsing can turn them
// into internal errors. Each authorized server accepts one session.
class SessionTransport {
 constructor(transport){this.source=transport}
 get sessionId(){return this.source.sessionId}
 close(){return this.source.close()}
 phase='new';
 async start(){
  const dispatch=this.onmessage;
  this.source.onclose=()=>this.onclose?.();
  this.source.onerror=e=>this.onerror?.(e);
  this.source.onmessage=(message,extra)=>{
   const {method,id}=message;
   const reject=(code,text)=>this.source.send({jsonrpc:'2.0',id,error:{code,message:text}}).catch(e=>this.onerror?.(e));
   if(method==='notifications/initialized'){
    if(id!==undefined)return reject(ErrorCode.InvalidRequest,'Expected a notification.');
    if(this.phase!=='negotiated'||!InitializedNotificationSchema.safeParse(message).success)return;
    this.phase='ready';
   }else if(method==='initialize'){
    if(id===undefined)return;
    if(this.phase!=='new')return reject(ErrorCode.InvalidRequest,'Session already initialized.');
    if(!InitializeRequestSchema.safeParse(message).success)return reject(ErrorCode.InvalidParams,'Invalid initialization.');
    this.phase='starting';
    this.initId=id;
   }else if(method==='tools/list'||method==='tools/call'){
    if(id===undefined)return;
    if(this.phase!=='ready')return reject(-32002,'Initialize the session first.');
    const schema=method==='tools/list'?ListToolsRequestSchema:CallToolRequestSchema;
    if(message.params?.task!==undefined||!schema.safeParse(message).success)
     return reject(ErrorCode.InvalidParams,'Invalid tool parameters.');
   }
   dispatch(message,extra);
  };
  await this.source.start();
 }
 send(message){
  if(this.phase==='starting'&&message.id===this.initId){
   if(message.result?.protocolVersion)this.phase='negotiated';
   else if(message.error)this.phase='new';
  }
  return this.source.send(message);
 }
}
class SessionServer extends Server {
 #used=false;
 async connect(transport){
  if(this.#used)throw Error('MCP_SESSION_CLOSED');
  this.#used=true;
  return super.connect(new SessionTransport(transport));
 }
}
export function toolServer(name,tools,invoke,describe=()=> 'Operation failed. Check Studio status before retrying.'){
 const allowed=new Map(tools.map(t=>[t.definition.name,t]));
 if(!tools.length||allowed.size!==tools.length)throw Error('MCP_TOOLS');
 const server=new SessionServer({name,version},{capabilities:{tools:{listChanged:false}}});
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
