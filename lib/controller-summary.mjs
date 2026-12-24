// Local display only. No user input is passed to the controller.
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

let pendingRead;
export function controllerSummary(){
 if(pendingRead)return pendingRead;
 pendingRead=new Promise(resolve=>{
  const socket=createConnection({path:'/run/studio-summary/check.sock'});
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
   try{finish(summaryFields(data))}catch{finish(null)}
  });
 }).finally(()=>{pendingRead=null});
 return pendingRead;
}
