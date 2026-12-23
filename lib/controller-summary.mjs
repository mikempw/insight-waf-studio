// Local display only. No user input is passed to the controller.
import {createConnection} from 'node:net';

export function summaryFields(data,now=Date.now()){
 const {at,pending,quarantined,dispositions,busy}=JSON.parse(data);
 if(!Number.isSafeInteger(at)||at<=0||at>now||now-at>10000||
    ![pending,quarantined,dispositions].every(n=>Number.isSafeInteger(n)&&n>=0)||
    quarantined!==2||pending<quarantined||dispositions>quarantined||typeof busy!=='boolean')
  throw Error('Controller summary unavailable');
 return {at,pending,quarantined,dispositions,busy};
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
