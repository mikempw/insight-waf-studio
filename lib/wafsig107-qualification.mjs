// One new detached policy. Neither custom JSON nor an existing policy
// is admitted. Removal is independent of current selection visibility.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {nativePath} from './plan-runtime.mjs';
import {hash} from './live-verify.mjs';
import {validatedProbe} from './validation-probe107.mjs';
import {pairedWafSignature107,wafSignature107 as fixed,ve107Form} from '../public/ve-scope107.mjs';

const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=ok=>{if(!ok)throw Error('WAF_SIGNATURE_UNQUALIFIED')};
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const snap=v=>typeof v==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}$/.test(v);
const key='asm policy /Common/qa_guard';
const command='studio-waf107-signature',undo='delete '+key;
export const signatureRow=Object.freeze({module:'asm',task:'Signature settings',object:'/Common/qa_guard',
 kind:'asm policy',key,command,extension:true,create:true,family:'paired107',id:'wafsig'});
const source='dee85f410178deedb682a712d2ec701c31177bec';
const trial='ceeb7c34295c993285f9da8180f983522aa16a2f68b3a1903c4ccaa12a2ff9c9';
export const signatureScope107='16694ce08021d0ec306cebde6b112320a3f33ec8b37e079e6ef5105091720d87';
const pins=['70891525107aa2fc4513261a28d46e05efc7aae15c858484fae979c5fdf0c271','74467b3547a8676f89f13a2ce3b477f4dac58bb7a2a3c320e4801c7917a0e532'];
const vendor=v=>typeof v==='string'&&/^[1-9][0-9]{0,14}$/.test(v);
const proposal='e4d336eef243a5eed8b23736c1d746a11c6f67caec7e73dd99495c3a0221fb55';
function exact(rows){
 check(same(rows,[signatureRow])&&fixed.id===command&&fixed.change===command&&fixed.undo===undo&&
  fixed.family==='wafsig'&&fixed.separate===true&&same(fixed.commands,[])&&hash(fixed.preview)===proposal&&
  same(fixed.rows,[{ve107:true,module:'asm',task:'Signature settings',object:'/Common/qa_guard',value:'200104718'}]));
}
const marker=(revision,identity)=>'STUDIO107 wafsig asm,ltm '+(identity?'IMPORTED '+revision+' '+identity:'ABSENT '+revision)+' COMPLETE\n';
export function signatureAnchor(raw,revision){
 const match=typeof raw==='string'&&/^STUDIO107 wafsig asm,ltm IMPORTED ([1-9][0-9]{0,14}) ([0-9a-f]{64}) COMPLETE\n$/.exec(raw);
 check(match&&vendor(revision)&&match[1]===revision);
 return {signatureIdentity:match[2]};
}
export function signatureState(rows,raw,held){
 exact(rows);
 check(arguments.length===3&&typeof raw==='string'&&typeof held==='boolean');
 const revision=raw.split(' ')[4];
 check(vendor(revision)&&(held?signatureAnchor(raw,revision):raw===marker(revision)));
 return true;
}
function admitted(){
 check(pairedWafSignature107===true&&ve107Form('asm','Signature settings')===fixed);
 const grants=new Set(),versions=new Set();
 let last=0;
 for(const [i,pin] of pins.entries()){
  const slot=i+1;
  check(hex(pin));
  const raw=read('../evidence/waf-107-signature-'+slot+'.json');
  check(hash(raw)===pin);
  const record=JSON.parse(raw),{grant,started,guards,finished}=record;
  check(hex(grant)&&grant!==trial&&!grants.has(grant)&&Array.isArray(guards)&&guards.length===4);
  grants.add(grant);
  const times=[started,...guards,finished];
  check(started>last&&times.every((t,j)=>Number.isSafeInteger(t)&&(!j||t>times[j-1]))&&
   guards[2]-guards[1]>=19000&&finished-guards.at(-1)>=3000&&finished-started<2700000);
  last=finished;
  const {revision}=record.result;
  check(vendor(revision));
  const result={result:'OBSERVED',status:'RESTORED',scope:signatureScope107,version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',
   family:'waf-signature',method:'tmsh-json-load',proposal:'e4d336eef243a5eed8b23736c1d746a11c6f67caec7e73dd99495c3a0221fb55',
   inverse:'2746f662a19d706d4ddaffe05e1b8c434e1251b31df896510413157710e10c49',signatureId:200104718,revision,
   installedVendor:true,selectedFieldsVerified:true,staging:false,blockingMode:'enabled',enforcementMode:'blocking',
   alarmAndBlockVerified:false,effectiveFlagsMatched:true,postStateInverse:'CLEAN',inverseOnly:true,reconciled:false,cleanup:true,disposableCopy:true,
   offlineRollbackVerified:false,policyContentVerified:false,serviceAttached:false,trafficVerified:false,
   productionApproved:false,deploymentEnabled:false};
  check(same(record,{version:'1.07',source,slot,grant,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result}));
  versions.add(revision);
 }
 return versions;
}
export function qualifiedSignature(rows,inverse){
 exact(rows);
 check(arguments.length===2&&same(inverse,[undo])&&admitted().size>0);
 return true;
}

// Native and browser replay cover only creation and removal of the policy
// object. The validated trial pair covers the separate JSON import path.
export async function signatureReview(rows,raw,snapshot){
 check(arguments.length===3&&snap(snapshot)&&signatureState(rows,raw,false));
 const signatureRevision=raw.split(' ')[4];
 check(admitted().has(signatureRevision));
 const command='create '+key+' active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8';
 const base='sys global-settings { hostname lab.example.invalid }\n',target='17.5.1.6';
 const ctx={atob,TextDecoder,TextEncoder,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(read('../public/offline-worker.js'),ctx);
 const data={operation:'verify',mode:'transaction',base,change:command,rollback:undo,strict:true,target};
 await ctx.onmessage({data:{mode:8,base,change:command,network:'',strict:true,target:target+'\n'+undo}});
 const result=spawnSync(nativePath,['review','-'],{input:JSON.stringify(data),env:{},encoding:'utf8',windowsHide:true,timeout:15000});
 const tx=ctx.tx;
 check(!result.error&&result.status===0&&same(tx,JSON.parse(result.stdout))&&tx.strict&&tx.status==='PASS'&&
  tx.target_version===target&&!tx.native_verified&&tx.staged_count===1&&tx.change_report.decision==='READY_FOR_REVIEW'&&
  tx.change_report.sha256.proposal===hash(command)&&tx.change_report.sha256.rollback===hash(undo)&&
  tx.change_report.sha256.baseline===hash(base)&&tx.change_report.coverage_gaps===0&&tx.findings.length===0&&
  tx.rollback_gate.verified===true&&tx.manual_rollback.matches_baseline===true&&
  tx.generated_rollback.matches_baseline===true&&tx.generated_rollback.script===undo+'\n');
 return {signatureScope:signatureScope107,signatureRevision,undo,baseline:hash(raw),modeled:hash(base),decision:'REVIEW',
  risks:[{code:'SEPARATE_INVERSE',reason:'Offline rehearsal covers policy removal only. The fixed policy import requires live verification of signature 200104718, its staging override and the changed-state inverse. The policy remains detached. Alarm, blocking action and traffic are untested.'}]};
}
export function signatureProgram(action,plan,rows){
 exact(rows);
 check(arguments.length===3&&plan?.change===command&&['inspect','review','deploy','rollback'].includes(action));
 const revisions=action==='rollback'?null:admitted();
 const args=['action='+action,"remove='"+undo+"'",'declaration='+proposal,'payload='+Buffer.from(fixed.preview).toString('base64')];
 if(action!=='inspect'){
  const rev=plan.signatureRevision;
  check(plan.format===2&&plan.signatureScope===signatureScope107&&plan.undo===undo&&snap(plan.original)&&hex(plan.untouched)&&
   hex(plan.boot)&&vendor(rev)&&plan.baseline===hash(marker(rev))&&(!revisions||revisions.has(rev)));
  args.push("original='"+plan.original+"'",'saved='+plan.untouched,'approved_boot='+plan.boot,'required_revision='+rev);
  if(action==='rollback'){
   check(snap(plan.changed)&&plan.changed!==plan.original&&hex(plan.signatureIdentity)&&
    plan.after===hash(marker(rev,plan.signatureIdentity)));
   args.push("changed='"+plan.changed+"'",'identity='+plan.signatureIdentity);
  }
 }
 const guard=read('live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");
 const probe=validatedProbe().replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const exporter=read('wafsig107-export.sh'),inventory=read('wafsig107-inventory.sh');
 check(hash(exporter)==='6eac097ca5e483c398cdd0d3f9963026a3fb68cfd717298eabc092342ce06768'&&
  hash(inventory)==='150ad5595d431d6f3511e828c99b5a80670ad1de21ff5482277571d412a94f4c'&&
  probe.includes('timeout -k 2 35 /bin/script')&&probe.includes('timeout --foreground -k 1 30 tmsh -q'));
 const script=['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  guard,probe,'(',...args,exporter,inventory,read('wafsig107-guest.sh'),')'].join('\n');
 check(Buffer.byteLength(script)<110000&&!script.includes('commit_priority')&&!script.includes('submit cli transaction\n'));
 return script;
}
