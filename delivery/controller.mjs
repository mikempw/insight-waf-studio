import {join} from 'node:path';
import {readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {controllerDir,enrollmentDir,present,privatePaths,readEnrollment} from '../lib/controller-store.mjs';

let service,mode='LOCAL',state='STARTING';
const home=join(controllerDir,'delivery');
function journal(receipt,op,since){
 if(!present(enrollmentDir))return null;
 readEnrollment();
 const db=new DatabaseSync(join(enrollmentDir,'live.sqlite'),{readOnly:true});
 try{
  if(!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='changes'").get())return null;
  // A previous successful run with this receipt must never make a refused
  // replay look successful. Require the current intent in the same journal.
  const stage=db.prepare('SELECT stage FROM changes WHERE id=?').get(receipt)?.stage;
  const intent=op==='deploy'?'DISPATCHING':'RESTORING';
  if(['RETAINED','RESTORED'].includes(stage)&&!db.prepare(
   'SELECT 1 FROM history WHERE id=? AND stage=? AND at>=?').get(receipt,intent,since))return 'PREVIOUS';
  return stage;
 }
 finally{db.close()}
}
function config(){
 const path=join(home,'service.json');
 if(!present(path))return;
 mode='MTLS';
 privatePaths(home,['service.json','client.key','ca.pem','client.pem']);
 const cfg=JSON.parse(readFileSync(path,'utf8'));
 if(!/^[a-zA-Z0-9.-]+:[1-9][0-9]{0,4}$/.test(cfg.address)||
   !/^[a-zA-Z0-9._-]{1,128}$/.test(cfg.namespace)||Object.keys(cfg).length!==2)throw Error('TEMPORAL_CONFIG');
 return cfg;
}
export async function startDelivery(){
 const fail=()=>{state='UNAVAILABLE'};
 try{
  privatePaths(home,[],!present(home));
  const external=config();
  const {startService}=await import('./service.mjs');
  service=await startService({home,external,readStage:journal,onFailure:fail});
  if(state==='STARTING')state='READY';
 }catch{fail()}
 if(state!=='READY')console.error('Delivery unavailable. Check the packaged Temporal runtime, controller storage and configured service. Device writes are paused.');
}
export async function deliveryStatus(){
 const current=state==='READY'&&!await service.healthy()?'UNAVAILABLE':state;
 return {mode,state:current,last:service?.latest()??null};
}
export function deliver(action,receipt,execute){
 if(state!=='READY'||!service)throw Error('TEMPORAL_UNAVAILABLE');
 return service.submit(action,receipt,execute);
}
export async function stopDelivery(){
 state='UNAVAILABLE';
 await service?.close();
}
