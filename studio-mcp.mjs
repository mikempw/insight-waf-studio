// Standard stdio entry point. The only default tool works offline.
// Connected tools share one authenticated session on the local controller.
import {StdioServerTransport} from '@modelcontextprotocol/sdk/server/stdio.js';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {absoluteSecretPath,readSecret} from './access.mjs';
import {outcome} from './audit.mjs';
import {actions} from './lib/action-tools.mjs';
import {tool,toolServer} from './lib/studio-mcp.mjs';
import {qualifyTransaction} from './lib/verified-plan.mjs';
import {planQualification} from './lib/plan-qualification.mjs';

process.chdir(fileURLToPath(new URL('.',import.meta.url)));
const offline=tool('studio_offline_verify','Check a scoped listing, proposed transaction and generated inverse with native Rust and WASM. No device contact or authorization.',{
 base:{type:'string',maxLength:4194304},change:{type:'string',minLength:1,maxLength:32000}
},['base','change'],true);
const env=process.env;
const selected=env.STUDIO_MCP_TOOLS?.split(',').map(x=>x.trim())??[];
const byName=new Map([...actions].map(([op,t])=>[t.definition.name,op]));
const ops=new Map(),tools=[offline];
const pin=env.STUDIO_MCP_RECEIPT;
const device=env.STUDIO_MCP_DEVICE_ID;
const check=ok=>{if(!ok)throw Error('Invalid Studio MCP configuration.')};
for(const name of selected){
 const op=byName.get(name);
 check(op&&!ops.has(name));
 if(op==='deployment/deploy'||op==='deployment/rollback')check(/^[a-f0-9]{64}$/.test(pin??''));
 if(op==='bigip/connect')check(device&&env.STUDIO_MCP_DEVICE_TOKEN_FILE);
 tools.push(actions.get(op));
 ops.set(name,op);
}
const port=env.STUDIO_MCP_PORT??'8090';
check(/^[1-9]\d{0,4}$/.test(port)&&Number(port)<=65535);
const origin='http://127.0.0.1:'+port;
let session,active,closing=false;
function deviceToken(path){
 check(absoluteSecretPath(path));
 const value=readFileSync(path,'utf8').trim();
 check(/^[!-~]{1,4096}$/.test(value));
 return value;
}
async function post(op,body){
 const headers={origin,'content-type':'application/json'};
 if(op==='session')headers.authorization='Bearer '+readSecret(env.STUDIO_MCP_TOKEN_FILE);
 else {check(session);headers['x-studio-session']=session}
 // Never redirect credentials or automatically repeat an interrupted call.
 const res=await fetch(origin+'/api/'+op,{method:'POST',headers,body:JSON.stringify(body),redirect:'error'});
 if(!res.ok){await res.body?.cancel();throw Error('CONTROLLER_REFUSED')}
 return res.json();
}
// Do not let a bare HTTP 200, a mismatched receipt, or a response for
// another phase appear as an MCP success. Unknown fields stay private.
function confirmPlan(op,args,result){
 const string=x=>typeof x==='string'&&x.trim().length>0;
 const delivery=Object.hasOwn(result,'delivery');
 if(delivery){
  const d=result.delivery,last=d?.last;
  check(['deployment/status','deployment/review'].includes(op)&&d&&Object.keys(d).length===3&&
   ['STARTING','READY','UNAVAILABLE'].includes(d.state)&&['LOCAL','MTLS'].includes(d.mode)&&
   (last===null||last&&Object.keys(last).length===3&&['deploy','rollback'].includes(last.op)&&
    ['QUEUED','RUNNING','RETAINED','RESTORED','RECOVERED_FAILURE','NOT_SENT','UNCONFIRMED'].includes(last.stage)&&
    Number.isSafeInteger(last.created)));
 }
 const only=(...fields)=>Object.keys(result).every(k=>['status','management','service','probeChanges',...(delivery?['delivery']:[]),...fields].includes(k));
 const {status,receipt,change,undo,decision,risks}=result;
 const bound=typeof receipt==='string'&&/^[a-f0-9]{64}$/.test(receipt);
 const plan=bound&&string(change)&&string(undo);
 check(!Array.isArray(result)&&(!Object.hasOwn(result,'management')||string(result.management))&&
  (!Object.hasOwn(result,'service')||string(result.service))&&
  (!Object.hasOwn(result,'probeChanges')||typeof result.probeChanges==='boolean'));
 switch(op){
  case 'deployment/enroll':
   return check(status==='ENROLLED'&&result.management===args.management&&only());
  case 'deployment/status':
   if(status==='SETUP'||status==='AVAILABLE')return check(only());
   return check(['DISPATCHING','RETAINED','RESTORING'].includes(status)&&plan&&only('receipt','change','undo'));
  case 'deployment/review':
   return check(status==='REVIEWED'&&plan&&change===args.change&&['REVIEW','READY_FOR_REVIEW'].includes(decision)&&
    Array.isArray(risks)&&risks.every(r=>r&&string(r.code)&&string(r.reason)&&Object.keys(r).length===2)&&
    only('receipt','change','undo','risks','decision'));
  case 'deployment/deploy':
   return check(status==='RETAINED'&&plan&&receipt===args.receipt&&only('receipt','change','undo'));
  case 'deployment/rollback':
   return check(status==='RESTORED'&&bound&&receipt===args.receipt&&only('receipt'));
  default:check(false);
 }
}
async function run(name,args){
 if(name===offline.definition.name){
  if(!planQualification())throw Error('ENGINE');
  return {...await qualifyTransaction(args.base,args.change),scope:'offline',deploymentApproved:false};
 }
 const op=ops.get(name);
 check(op&&session);
 if(op==='deployment/deploy'||op==='deployment/rollback')check(pin&&args.receipt===pin);
 if(op==='bigip/connect'){
  check(args.id===device&&Object.keys(args).length===1);
  args={id:device,token:deviceToken(env.STUDIO_MCP_DEVICE_TOKEN_FILE)};
 }
 const result=await post(op,args);
 if(op==='bigip/list'&&result.waf==='unprovisioned')throw Error('ASM_UNPROVISIONED');
 if(result.status==='RECOVERED_FAILURE')throw Error('RECOVERED_FAILURE');
 if(result.status==='SETUP'&&op!=='deployment/status')throw Error('ENROLLMENT');
 if(['blocked','partial','failed'].includes(outcome(result)))throw Error('BLOCKED');
 if(op.startsWith('deployment/'))confirmPlan(op,args,result);
 return result;
}

const server=toolServer('insight-studio',tools,(name,args)=>{
 check(!closing);
 return active=run(name,args);
},e=>{
 const code=/^(?:ASM_UNPROVISIONED|RECOVERED_FAILURE|ENROLLMENT|BLOCKED|ENGINE|ROLLBACK_BLOCK|ENGINE_DISAGREEMENT|UNSUPPORTED_TASK|UNSUPPORTED_SYNTAX|RUST_[A-Z_]+|CONTROLLER_REFUSED)$/.test(e.message)?e.message:'UNCONFIRMED';
 return code+'. Check Studio status before retrying.';
});
async function close(){
 if(closing)return;
 closing=true;
 await active?.catch(()=>{});
 if(session)await post('logout',{}).catch(()=>{});
 await server.close();
}
try{
 if(ops.size){
  session=(await post('session',{})).session;
  check(typeof session==='string'&&/^[a-f0-9]{64}$/.test(session));
 }
 process.stdin.once('end',close);
 process.stdout.once('error',close);
 await server.connect(new StdioServerTransport(process.stdin,process.stdout,{maxBufferSize:9*1024*1024}));
}catch{
 console.error('Studio MCP failed to start. Check local settings and controller access.');
 process.exitCode=1;
 await close();
}
