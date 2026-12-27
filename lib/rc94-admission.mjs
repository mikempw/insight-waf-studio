// The caller cannot activate a deployment by supplying claims, setting an
// environment variable or selecting a policy path. Admission is a local
// administrator's exact, short-lived binding of authenticated records.
// The controller and service must still consume their durable dispatch claims.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {priorityDigests} from './pool-priority-adapter.mjs';

import {evaluateReadiness,readinessScope} from './rc47-readiness.mjs';

const base='/etc/insight-studio';
const path=base+'/production-pool94.json';
const hash=data=>createHash('sha256').update(data).digest('hex');
const files=['rc47-readiness','rc94-admission','rc94-pool-controller','rc88-deployment',
 'rc88-deployment-mcp','rc88-deployment-journal','pool-priority-adapter','pool-mcp-service',
 'pool-service-host','rc88-controller-lock','journal-integrity','pool-session','rc88-deployment-session','pool-trial-session'];

export function poolImplementation(){
 return hash(JSON.stringify(files.map(name=>[name,hash(fs.readFileSync(new URL(name+'.mjs',import.meta.url)))])));
}
const loaded=poolImplementation();

function protectedRecord(){
 if(fs.realpathSync(path)!==path)return null;
 for(const dir of ['/etc',base]){
  const d=fs.lstatSync(dir);
  if(!d.isDirectory()||d.uid!==0||(d.mode&0o022))return null;
 }
 const {O_RDONLY,O_NOFOLLOW,O_NONBLOCK}=fs.constants;
 const fd=fs.openSync(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
 try{
  const f=fs.fstatSync(fd,{bigint:true});
  if(!f.isFile()||f.uid!==0n||f.nlink!==1n||f.size>1024n||(f.mode&0o7777n)!==0o640n)return null;
  const bytes=fs.readFileSync(fd);
  const after=fs.lstatSync(path,{bigint:true});
  if(after.dev!==f.dev||after.ino!==f.ino||after.ctimeNs!==f.ctimeNs||BigInt(bytes.length)!==f.size)return null;
  return bytes;
 }finally{fs.closeSync(fd)}
}

function admittedPool(plan,scope,evidence,now){
 try{
  if(process.platform!=='linux'||process.getuid()===0||plan.proposal!==priorityDigests.proposal||
   plan.inverse!==priorityDigests.inverse||plan.probeCount!==16||plan.adapter!==loaded||
   poolImplementation()!==loaded)return false;
  const bytes=protectedRecord();
  if(!bytes)return false;
  const {issued,expires}=JSON.parse(bytes);
  const t=Date.now();
  if(!Number.isSafeInteger(issued)||!Number.isSafeInteger(expires)||issued<evidence.inspection.at||
   issued>now||now>t||t>=expires||expires>Math.min(issued+30000,evidence.approval.expires,
    evidence.native.expires,evidence.reservation.expires,evidence.reservation.at+30000))return false;
  const exact={format:'studio.production.pool94',uid:process.getuid(),scope,adapter:loaded,
   records:hash(JSON.stringify(evidence)),issued,expires};
  return bytes.equals(Buffer.from(JSON.stringify(exact)+'\n'));
 }catch{return false}
}

export function evaluateDeployment(plan,evidence){
 const now=Date.now();
 const decision=evaluateReadiness(plan,evidence,now);
 if(decision.blockers.length===1&&decision.blockers[0]==='PRODUCTION_DISABLED'&&
    admittedPool(plan,readinessScope(plan),evidence,now))return {deploymentEnabled:true,blockers:[]};
 return decision;
}
