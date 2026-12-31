// Only the standalone direct creation. A service merge, an existing policy
// or the archived enforcement mismatch must never authorize this branch.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {nativePath} from './plan-runtime.mjs';
import {hash} from './live-verify.mjs';
import {validatedProbe} from './validation-probe107.mjs';
import {pairedWaft107,ve107Form} from '../public/ve-scope107.mjs';

const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=ok=>{if(!ok)throw Error('WAFT_UNQUALIFIED')};
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const snap=v=>typeof v==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}$/.test(v);
const key='asm policy /Common/qa_guard';
const params='active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8';
const command='create '+key+' '+params;
const declaration=key+' { '+params+' }\n';
const undo='delete '+key;
export const waftRow=Object.freeze({module:'asm',task:'WAF policy',object:'/Common/qa_guard',
 kind:'asm policy',key,command,extension:true,create:true,family:'paired107',id:'waft'});
export const waftTrialScope='b292fa6bc7b160c9a1516aa18a3970419570d8d10914af16cb6934258e3e18dc';
const pins=['6ad30049ddc64b0f5b00d6df93f79c82cd5e2ee5ecda33cd73af4a65fc1fcd8c',
 '7545d021761460027ec1c3aed1480c5b0d7c7ed991397f8a0cf8a98e979bda95'];
const revisions=['bbb37423c8af775a8de34fe44973d4e0e6724259','3c4a595d5d992acaf607283f3632cdab238eec48'];
const marker=state=>'STUDIO107 waft asm,ltm '+state+' COMPLETE\n';

export function waftState(rows,raw,held){
 check(arguments.length===3&&same(rows,[waftRow])&&typeof held==='boolean'&&
  raw===marker(held?'TRANSPARENT':'ABSENT'));
 return true;
}
export function qualifiedWaft(rows,inverse){
 check(arguments.length===2&&pairedWaft107===true&&same(rows,[waftRow])&&same(inverse,[undo]));
 const form=ve107Form('asm','WAF policy');
 check(form?.family==='waft'&&form.change===command&&form.undo===undo&&form.separate===true&&
  same(form.commands,[command])&&same(form.rows,[{ve107:true,module:'asm',task:'WAF policy',object:'/Common/qa_guard',value:'disabled'}]));
 const seen=new Set();
 let previous=0;
 for(const [i,pin] of pins.entries()){
  const slot=i+1,raw=read('../evidence/waf-107-direct-'+slot+'.json');
  check(hash(raw)===pin);
  const record=JSON.parse(raw),{grant,trial,started,guards,finished}=record;
  for(const v of [grant,trial]){check(hex(v)&&!seen.has(v));seen.add(v)}
  const times=[started,...guards,finished];
  check(guards.length===5&&started>previous&&times.every((t,j)=>Number.isSafeInteger(t)&&(!j||t>times[j-1]))&&finished-started<2700000);
  previous=finished;
  check(same(record,{version:'1.07',source:revisions[i],slot,grant,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,
   result:{result:'OBSERVED',status:'RESTORED',scope:waftTrialScope,version:'17.5.1.6',build:'0.0.25',
    modules:'asm,ltm',family:'waf-policy',method:'tmsh-create',proposal:hash(command),inverse:hash(undo),
    requested:'disabled',observed:'disabled',enforcementMode:'transparent',matched:true,exportModeCompared:true,
    identityVerified:true,policyContentVerified:false,offlineRollbackVerified:true,postStateInverse:'CLEAN',
    inverseOnly:true,reconciled:false,cleanup:true,disposableCopy:true,serviceAttached:false,
    trafficVerified:false,productionApproved:false,deploymentEnabled:false}}));
 }
 return true;
}

// Replay the exact isolated baseline used in the two trials. The live
// controller independently checks absence and actual inventory digests.
export async function waftReview(rows,raw,snapshot){
 check(arguments.length===3&&snap(snapshot)&&waftState(rows,raw,false)&&qualifiedWaft(rows,[undo]));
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
 return {waftScope:waftTrialScope,undo,baseline:hash(raw),modeled:hash(base),decision:'REVIEW',
  risks:[{code:'SEPARATE_INVERSE',reason:'This creates one detached transparent policy on an empty ASM and LTM lab profile. Studio checks its identity and mode and validates deletion on the changed state. Policy content, traffic protection and listener attachment remain unverified.'}]};
}

export function waftProgram(action,plan,rows){
 check(arguments.length===3&&same(rows,[waftRow])&&plan?.change===command&&['inspect','review','deploy','rollback'].includes(action));
 if(action!=='rollback')qualifiedWaft(rows,[undo]);
 const args=['action='+action,"create='"+command+"'","remove='"+undo+"'",
  'declaration='+hash(declaration),'payload='+Buffer.from(declaration).toString('base64')];
 if(action!=='inspect'){
  check(plan.format===2&&plan.waftScope===waftTrialScope&&plan.undo===undo&&snap(plan.original)&&hex(plan.untouched)&&hex(plan.boot));
  args.push("original='"+plan.original+"'",'saved='+plan.untouched,'approved_boot='+plan.boot);
  if(action==='rollback'){
   check(snap(plan.changed)&&plan.changed!==plan.original&&plan.after===hash(marker('TRANSPARENT')));
   args.push("changed='"+plan.changed+"'");
  }
 }
 const guard=read('live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");
 const probe=validatedProbe().replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const exporter=read('waft107-export.sh');
 check(hash(exporter)==='241778aaae383bd940ad139bb6c3db2fe175b5a21aa61a8a5731697ab8ce48e4'&&
  hash(declaration)==='00bb8c61a50011604299a3d3affe43244ab82af6f0ee0135b67772752986b1cf'&&
  probe.includes('timeout -k 2 35 /bin/script')&&probe.includes('timeout --foreground -k 1 30 tmsh -q'));
 const script=['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  guard,probe,'(',...args,exporter,read('waft107-guest.sh'),')'].join('\n');
 check(Buffer.byteLength(script)<110000&&!script.includes('commit_priority')&&!script.includes('submit cli transaction\n'));
 return script;
}
