// Fixed attended recovery on the enrolled pair. The live path is absent
// from the browser and Docker build. Never accept a replacement journal.
import {readFileSync,existsSync} from 'node:fs';
import {userInfo} from 'node:os';
import {isDeepStrictEqual as same} from 'node:util';
import {connect,isolated} from './rc94-isolated.mjs';
import {assertSamples,exerciseRecovery,change,undo} from './rc49-service.mjs';
import {original} from '../lib/rc91-original-journal.mjs';
import {readRecoveryDecision,validateRecoveryDecision} from '../lib/rc91-studio-policy.mjs';
import {sha,protectedFile,writePrivate,syncDir,verifyDirectory} from '../lib/rc88-saved-config.mjs';
const root=userInfo().homedir+'/.local/state/insight-studio';
const check=x=>{if(!x)throw Error('Live recovery unconfirmed')};
const modules=['asm,ltm','apm,ltm'];
const phases=['START','BEFORE','CHANGED','REVERTED'];
export function recoveryCode(){
 return sha(JSON.stringify(['rc94-live.mjs','rc94-isolated.mjs','rc94-isolate.py',
  'rc49-service.mjs','rc49-service.sh','rc50-setup.sh','rc29-network.mjs','rc32-live.mjs',
  '../offline/src/probe.sh','../offline/src/interactive.sh','../offline/src/transport-probe.sh',
  've-protocol.mjs','../lib/rc91-studio-policy.mjs'].map(file=>
   sha(readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n')))));
}
export function verifyRehearsal(r,index){
 check([0,1].includes(index)&&r.result==='OBSERVED'&&r.version==='17.5.1.6'&&r.build==='0.0.25'&&
  r.modules===modules[index]&&r.outcome==='REHEARSED'&&same(r.origins,['AB'])&&
  r.restored===true&&r.productionApproved===false&&r.deploymentEnabled===false&&
  r.historicalRecoveryVerified===false&&r.managementRestored===true&&r.licensedRestore===true&&
  r.rollbackVerified===true&&r.serviceRecoveryVerified===true&&r.validationOnly===false&&
  Number.isSafeInteger(r.started)&&Number.isSafeInteger(r.finished)&&r.started<r.finished&&
  r.finished-r.started<600000&&r.finished<=Date.now()&&same(Object.keys(r.samples),phases.slice(1)));
 for(const phase of phases.slice(1)){
  check(Array.isArray(r.samples[phase])&&r.samples[phase].length<=32);
  assertSamples(phase,r.samples[phase]);
 }
 return r;
}
export async function rehearse(host,sockets,anchor,index){
 const link=connect(host,sockets,anchor,index);
 const current=original();
 const read=()=>validateRecoveryDecision(readRecoveryDecision(),original().binding,Date.now());
 const d=read(),ref=d.references[index],code=recoveryCode(),intent=sha(JSON.stringify(d));
 const guard=()=>check(d.expires>Date.now()+30000&&same(read(),d)&&same(current,original())&&
   code===d.code&&code===recoveryCode()&&sha(link.target.host)===ref.target);
 guard();
 check(d.expires>Date.now()+660000);
 verifyDirectory(root);
 const path=i=>root+'/rc94-recovery-'+intent+'-'+i+'-';
 const record=(file,value)=>{
  writePrivate(path(index)+file+'.json',Buffer.from(JSON.stringify(value)));
  syncDir(root);
 };
 check(!existsSync(path(index)+'intent.json')&&!existsSync(path(index)+'done.json'));
 if(index){
  const prior=JSON.parse(protectedFile(path(0)+'done.json',16384));
  check(prior.intent===intent);
  verifyRehearsal(prior.result,0);
 }
 const started=Date.now();
 const report=await isolated(link,index,ref,async(guest,client,confirm)=>{
  await confirm();
  guard();
  record('intent',{intent,reference:ref,started,change,undo,code});
  let n=0;
  const result=await exerciseRecovery(guest,client,{...ref,confirm:async phase=>{
   check(phase===phases[n++]);
   await confirm();
   guard();
   record(phase,{intent,phase,at:Date.now()});
  }});
  check(n===4&&result.rows.length===1);
  return result.rows[0];
 });
 guard();
 check(report.build==='17.5.1.6/0.0.25');
 const result=verifyRehearsal({...report,version:'17.5.1.6',build:'0.0.25',result:'OBSERVED',
  started,finished:Date.now(),validationOnly:false,licensedRestore:true,managementRestored:true,
  rollbackVerified:true,serviceRecoveryVerified:true,historicalRecoveryVerified:false,deploymentEnabled:false},index);
 record('done',{intent,result});
 return result;
}
