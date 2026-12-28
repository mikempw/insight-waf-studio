// Opt-in, server-side operator for a single enrolled standalone BIG-IP.
// The browser never selects a transport, credentials, probe, or inverse.
import {deliver,deliveryStatus} from '../delivery/controller.mjs';
import {join} from 'node:path';
import {enrollmentDir,present,initializeEnrollment,readEnrollment} from '../lib/controller-store.mjs';
import {sshArguments} from '../lib/plan-runtime.mjs';
import {DatabaseSync} from 'node:sqlite';
import {get} from 'node:http';
import {settings} from './studio-live.mjs';
import {hash} from '../lib/live-verify.mjs';
import {planQualification} from '../lib/plan-qualification.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {requirePlan as check,compileProposal} from '../lib/verified-plan.mjs';
import {callPlan} from '../lib/plan-mcp.mjs';

export function servicePolicy(text){
 const cfg=JSON.parse(text);
 check(cfg&&Object.keys(cfg).sort().join(',')==='after,before'&&
  [cfg.before,cfg.after].every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)),'PROBE_POLICY');
 return cfg;
}
function sample(host,expected){
 return new Promise(resolve=>{
  let bytes=0;
  const parts=[];
  const req=get({host,family:4,port:80,path:'/',agent:false,headers:{Connection:'close'}},res=>{
   res.on('data',b=>{bytes+=b.length;if(bytes>1048576)req.destroy();else parts.push(b)});
   res.on('end',()=>resolve(res.complete&&res.statusCode===200&&bytes>0&&bytes<=1048576&&hash(Buffer.concat(parts))===expected));
   res.on('error',()=>resolve(false));
  });
  const timer=setTimeout(()=>req.destroy(),2500);
  req.on('error',()=>resolve(false));
  req.on('close',()=>{clearTimeout(timer);resolve(false)});
 });
}
let busy=false;
export async function runPlan(action,args,user,valid){
 check(valid(),'SESSION');
 const execute=()=>perform(action,args,user,valid);
 if(action==='deploy'||action==='rollback')return deliver(action,args.receipt,execute);
 const result=await execute();
 if(action==='status'||action==='review')result.delivery=await deliveryStatus();
 return result;
}
async function perform(action,args,user,valid){
 check(!busy,'BUSY');
 busy=true;
 try{
  check(planQualification(),'ENGINE');
  check(valid(),'SESSION');
  if(action==='enroll'){
   initializeEnrollment(args);
   return {status:'ENROLLED',management:args.management};
  }
  if(!present(enrollmentDir)){
   check(action==='status'||action==='review','ENROLLMENT');
   return {status:'SETUP'};
  }
  const dir=enrollmentDir;
  function enroll(){
   const {config,hosts,identity,policy:bytes}=readEnrollment(dir);
   const cfg=settings(config),policy=servicePolicy(bytes);
   check(hosts.startsWith(cfg.management+' ')&&!/[\r\n]/.test(hosts),'HOST');
   return {...cfg,policy,identity,target:hash(JSON.stringify([cfg,hosts]))};
  }
  const current=enroll(),{target,management,service,policy}=current;
  const actor=hash(JSON.stringify([user,policy]));
  const guest=sshArguments(current,join(dir,'known_hosts'));
  const db=new DatabaseSync(join(dir,'live.sqlite'));
  try{
   if(action==='review'||action==='deploy'){
    const change=action==='review'?args.change:JSON.parse(db.prepare('SELECT plan FROM changes WHERE id=? AND target=?').get(args.receipt,target)?.plan??'{}').change;
    check(change,'CONSUMED');
    const rows=compileProposal(change);
    if(rows[0].extension)requireExtendedQualification(rows);
   }
   const result=await callPlan(action,args,{guest,db,actor,target,
    confirm(){check(valid()&&JSON.stringify(current)===JSON.stringify(enroll()),'ENROLLMENT_CHANGED')},
    async probe(phase){
     for(let i=0;i<16;i++)if(!await sample(service,policy[phase]))return false;
     return true;
    }});
   if(action==='rollback'&&result.status==='RESTORED')result.receipt=args.receipt;
   return {...result,management,service,probeChanges:policy.before!==policy.after};
  }finally{db.close()}
 }finally{busy=false}
}
