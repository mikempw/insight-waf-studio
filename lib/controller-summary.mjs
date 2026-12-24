// Local display only. No user input is passed to the controller.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {priorityDigests} from './pool-priority-adapter.mjs';
import {createConnection} from 'node:net';

export function summaryFields(data,now=Date.now()){
 return pairedSummary(JSON.parse(data),now);
}

// The original pair has two unresolved scopes. A single disposition covers both.
// Counting the record does not authenticate its signatures or release either hold.
export function pairedSummary({at,pending,quarantined,dispositions,busy,drafts,preparedAt},now=Date.now()){
 if(!Number.isSafeInteger(at)||at<=0||at>now||now-at>10000||
    quarantined!==2||pending!==2||![0,1].includes(dispositions)||typeof busy!=='boolean')
  throw Error('Controller summary unavailable');
 const result={at,pending,quarantined,dispositions,busy};
 if(drafts===2&&Number.isSafeInteger(preparedAt)&&preparedAt>0&&preparedAt<=at)
  Object.assign(result,{drafts,preparedAt});
 return result;
}

// Studio checks the controller result against its own fixed operation policy
// and the RC.91 recorded VE validation. Only the sanitized outcome reaches UI.
const digest=text=>createHash('sha256').update(text).digest('hex');
const command=n=>digest('modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_b:8443 { priority-group '+n+' } }');
const policy=['asm,ltm','apm,ltm'].map(modules=>digest(JSON.stringify([
 '17.5.1.6','0.0.25',modules,'ltm.pool.modify','/Common/qa_origin','/Common/qa_backend_b:8443',5,15,5,16,
 ['A','B','A'],['AUTHENTICATED_RECOVERY_DECISION','LICENSED_RESTORE_PROOF','EXCLUSIVE_MANAGEMENT',
 'FRESH_PAIRED_BASELINE','ISOLATED_NETWORK','SETUP_AND_INVERSE_REHEARSED','SINGLE_USE_APPROVAL']
])));
export function accessFields(data,now=Date.now()){
 const record=JSON.parse(data);
 const {at,preparedAt,status}=record;
 const managed=record.policy==='STUDIO_PAIR';
 if(!Number.isSafeInteger(at)||at<=0||at>now||now-at>10000)throw Error('Stale check');
 if(status==='BUSY'&&isDeepStrictEqual(record,{at,status}))return {at,status};
 if(!Number.isSafeInteger(preparedAt)||preparedAt<=0||preparedAt>at||
    !isDeepStrictEqual(record,{at,preparedAt,status:'HOLD',...(managed?{policy:'STUDIO_PAIR'}:{}),operations:policy,lock:'TESTED_AND_RELEASED',offline:'MODELED_PAIR_AND_DRIFT',
     evidence:'f001a47d384cacb6b8b54be262c62b3f4c39964b7acbff794494b222951e1131'})||
    priorityDigests.proposal!==command(15)||priorityDigests.inverse!==command(5))
  throw Error('Unexpected recovery check');
 return {at,preparedAt,status,...(managed?{studioPairReservedAndReleased:true}:{}),commandsMatched:true,offlineReplay:true,controllerLockTested:true,lockReleased:true,
  independentApproval:false,exclusiveWriterProven:false,rollbackVerified:false,deploymentEnabled:false};
}

const pending=new Map();
export const controllerSummary=()=>readController('check.sock',summaryFields);
export const controllerAccess=()=>readController('recovery.sock',accessFields);
function readController(name,parse){
 if(pending.has(name))return pending.get(name);
 const request=new Promise(resolve=>{
  const socket=createConnection({path:'/run/studio-summary/'+name});
  let data='';
  const timer=setTimeout(()=>finish(null),4000);
  function finish(value){
   clearTimeout(timer);
   socket.destroy();
   resolve(value);
  }
  socket.setEncoding('utf8');
  socket.on('data',chunk=>{
   data+=chunk;
   if(data.length>512)finish(null);
  });
  socket.on('error',()=>finish(null));
  socket.on('end',()=>{
   try{finish(parse(data))}catch{finish(null)}
  });
 }).finally(()=>pending.delete(name));
 pending.set(name,request);
 return request;
}
