// Single local lab. The browser cannot supply a target, key path, SSH options,
// a remote command, or a replacement for the inspected running configuration.
import {execFile} from 'node:child_process';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {resolve} from 'node:path';
import {randomUUID,createHash} from 'node:crypto';
import {generatedRecovery,combinedConstraint,combinedMonitorWarning,monitorRecoveryAdvice} from './public/rollback-evidence.mjs';
import {check} from './public/policy.mjs';
const digest=s=>createHash('sha256').update(s).digest('hex');
// Mirror Device::verify_payload's serde_json serialization of this flat,
// ASCII-only profile. The scoped export alone cannot identify the lab.
function profileHash(p){
  const keys=['account_sha256','build','ha','ltm_level','ltm_sha256','network_sha256',
    'permission_probe','running_sha256','schema','target'];
  if(p.transport==='interactive')keys.push('transport');
  check(p.schema==='bigip-offline/lab-v1'&&['minimum','nominal','dedicated'].includes(p.ltm_level)&&
    Object.keys(p).sort().join(',')===keys.join(',')&&
    keys.filter(k=>k.endsWith('_sha256')).every(k=>typeof p[k]==='string'&&/^[0-9a-f]{64}$/.test(p[k]))&&
    p.running_sha256!==digest(''),'Invalid lab profile. Repeat inspection.');
  return digest(JSON.stringify(p,keys));
}
const binary=resolve('offline/bin/linux-x86_64/bigip-offline');
import {isIPv4} from 'node:net';
function run(args){
  return new Promise((ok,fail)=>{
    execFile(binary,args,{timeout:195000,maxBuffer:40*1024*1024,env:{PATH:'/usr/bin:/bin',HOME:process.env.HOME,LC_ALL:'C'}},(err,out)=>{
      try{
        const r=JSON.parse(out);
        if(err&&![1,2,3,4].includes(err.code))throw Error();
        if(r.status==='ERROR'){
          fail(Error(r.mode==='trusted-device'?r.message:'Verification input rejected. Check the baseline, proposal and target.'));return;
        }
        ok(r);
      }catch{fail(Error('Local verifier unavailable or response incomplete. Check the lab before retrying.'))}
    });
  });
}
export function trustedLab(env,valid,invoke=run){
  const enabled=env.STUDIO_VERIFY_VE==='yes';
  const host=env.VE_HOST;
  if(enabled){
    check(isIPv4(host),'Use a single IPv4 address from the dedicated WSL known_hosts file.');
    check(env.BIND==='127.0.0.1'&&!env.STUDIO_AUTH_FILE&&!env.INVENTORY&&!env.REPLAY_CONTROLLER&&
      env.ALLOW_INACTIVE_CREATE!=='yes'&&env.ALLOW_INACTIVE_UPDATE!=='yes'&&env.ALLOW_STAGE!=='yes',
      'Start the VE check with the isolated WSL launcher.');
    check(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/.test(env.VE_USER||'')&&
      [env.VE_PINS,env.VE_KEY].every(v=>v?.startsWith('/')),'Set the dedicated lab account and SSH files in WSL.');
  }
  const ssh=[env.VE_USER+'@'+host,env.VE_PINS,env.VE_KEY];
  let active=null,busy=false;
  function discard(owner){if(active?.owner===owner){clearTimeout(active.timer);active=null}}
  async function action(op,b,owner){
    check(enabled&&valid(owner),'VE verification is disabled. Use the WSL lab launcher and sign in.');
    check(!busy,'A VE check is already running.');
    busy=true;
    try{
      if(op==='inspect'){
        check(Object.keys(b).length===0,'The lab target is fixed in WSL.');
        if(active)discard(active.owner);
        const r=await invoke(['lab-probe',...ssh,'--inspect-standalone','--export-ltm']);
        const {profile:p,base}=r;
        check(valid(owner)&&r.status==='REVIEW'&&r.sent===0&&p?.target==='17.5.1.6'&&p.build==='0.0.25'&&p.ha==='Standalone'&&p.permission_probe==='read-and-discard'&&
          typeof base==='string'&&base.trim()&&digest(base)===p.ltm_sha256,'No matched standalone LTM export. Inspect your lab.');
        const scope=profileHash(p);
        const id=randomUUID(),expires=Date.now()+600000;
        const timer=setTimeout(()=>discard(owner),600000);timer.unref();
        active={id,owner,scope,profile:p,base,expires,timer};
        return {host,id,expires,base,version:p.target,build:p.build,sha256:p.ltm_sha256,level:p.ltm_level};
      }
      const item=active;
      check(op==='compare'&&item?.owner===owner&&item.id===b.id&&item.expires>Date.now(),'Inspect the lab again. No current matching snapshot.');
      check(Object.keys(b).sort().join(',')==='change,confirm,id'&&b.confirm===host&&typeof b.change==='string'&&
        b.change.trim()&&Buffer.byteLength(b.change)<=32768,'Confirm the displayed lab IP and use a batch up to 32 KiB.');
      discard(owner);
      check(!combinedMonitorWarning(b.change),monitorRecoveryAdvice);
      const dir=await mkdtemp('/tmp/studio-verify-');
      try{
        const base=dir+'/running.conf',batch=dir+'/batch.tmsh',profile=dir+'/profile.json';
        for(const [file,text] of [[base,item.base],[batch,b.change],[profile,JSON.stringify({profile:item.profile})]])
          await writeFile(file,text,{mode:0o600,flag:'wx'});
        const local=await invoke(['transaction',base,batch,'--strict','--target',item.profile.target]);
        const bound=tx=>generatedRecovery(tx)&&tx.change_report?.sha256?.baseline===item.profile.ltm_sha256&&
          tx.change_report.sha256.proposal===digest(b.change)&&tx.change_report.sha256.rollback===digest(tx.generated_rollback.script);
        const constraint=combinedConstraint(local);
        check(!constraint,constraint?.message);
        check(bound(local)&&
          local.changes?.length>0&&['READY_FOR_REVIEW','REVIEW'].includes(local.change_report?.decision),
          'Verification blocked. Check strict coverage, risk and generated rollback.');
        check(valid(owner)&&item.expires>Date.now(),'Session or snapshot expired. Proposal withheld.');
        const r=await invoke(['compare-on-trusted-device',base,batch,...ssh,'--send-candidate','--profile',profile,'--transaction']);
        check(valid(owner)&&item.expires>Date.now()&&r.mode==='trusted-comparison'&&r.same_baseline_verified===true&&r.device?.unchanged===true,
          'No verified post-check. Stop and inspect the lab.');
        const checkResult=r.rehearsal;
        const inverse=local.generated_rollback.script;
        const combined=checkResult?.status==='NATIVE_PASS'&&checkResult.native_verified===true&&
          checkResult.unchanged===true&&r.device.profile_sha256===item.scope&&checkResult.profile_sha256===item.scope&&
          bound(r.offline)&&r.offline.generated_rollback.script===inverse&&
          r.offline.change_report.decision===local.change_report.decision;
        const pass=combined&&r.status===(local.change_report.decision==='REVIEW'?'REVIEW':'PASS')&&
          r.forward_comparison_status==='PASS'&&r.device.native_verified===true&&r.native_verified===true&&r.agreement==='BOTH_PASS'&&r.device.status==='NATIVE_PASS'&&r.offline?.rollback_gate?.verified===true;
        return {state:pass?'verified':'blocked',native:r.device.status,agreement:r.agreement,unchanged:true,
          rehearsed:!!combined,inverse:digest(inverse),messageId:r.device.observed_message_id??checkResult?.observed_message_id,version:item.profile.target,build:item.profile.build,
          proposal:digest(b.change),baseline:item.profile.ltm_sha256,risk:local.change_report.decision,
          profile:item.scope,fullBaseline:item.profile.running_sha256,expires:item.expires,
          validationOnly:true,deploymentApproved:false,reviewRequired:local.change_report.decision==='REVIEW'};
      }finally{await rm(dir,{recursive:true,force:true})}
    }finally{busy=false}
  }
  return {action,discard,host:enabled?host:null};
}
