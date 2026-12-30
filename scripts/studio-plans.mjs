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
import {attachmentEndpoint} from '../lib/attachment107-qualification.mjs';
import {callPlan} from '../lib/plan-mcp.mjs';

export function servicePolicy(text){
 const cfg=JSON.parse(text);
 check(cfg&&Object.keys(cfg).sort().join(',')==='after,before'&&
  [cfg.before,cfg.after].every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)),'PROBE_POLICY');
 return cfg;
}
function sample(host,expected){
 return new Promise(resolve=>{
  // A late event-loop turn can deliver a buffered response before the
  // timer callback. One monotonic budget covers connect through the body.
  const deadline=performance.now()+2500;
  let bytes=0;
  const parts=[];
  const fail=()=>{resolve(false);req.destroy()};
  const req=get({host,family:4,port:80,path:'/',agent:false,headers:{Connection:'close'}},res=>{
   res.on('error',()=>resolve(false));
   if(performance.now()>=deadline||res.statusCode!==200)return fail();
   res.on('data',b=>{bytes+=b.length;if(bytes>1048576||performance.now()>=deadline)fail();else parts.push(b)});
   res.on('end',()=>resolve(res.complete&&bytes>0&&bytes<=1048576&&
    performance.now()<deadline&&hash(Buffer.concat(parts))===expected));
  });
  const timer=setTimeout(fail,Math.max(0,Math.ceil(deadline-performance.now())));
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
    if(rows[0].extension){
     // Detached objects and settings must preserve the enrolled service.
     // Do not impose this new precondition on an existing rollback.
     check(policy.before===policy.after,'EXTENDED_SERVICE_POLICY');
     if(rows[0].family==='paired107'&&rows[0].id==='attach')
      check(attachmentEndpoint(service,policy),'EXTENDED_SERVICE_POLICY');
     requireExtendedQualification(rows);
    }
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
