// Detached, fresh ASM declaration only. No device transport or policy content.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {asm34} from './rc34-asm.mjs';

const object='asm policy /Common/qa_guard';
export const explicitCreate='create '+object+' active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8';
export const explicitDelete='delete '+object;
// The enclosing grant restores the original enabled service on either
// side of the temporary detached disabled policy.
export const explicitScope='e33f5d9291aacc015a18df9fdca69dc47c4e1591b4c1803758c9a88209955f25';
const check=(ok,code)=>{if(!ok)throw Error(code)};

export async function explicitGuardPreflight(){
 const {wafScope}=await import('./attended-waf.mjs');
 const target='17.5.1.6',empty='sys global-settings { hostname lab.example.invalid }\n';
 const fixture=asm34[12].text,policy=fixture.split('\n')[1]+'\n';
 check(hash(JSON.stringify([wafScope,explicitCreate,explicitDelete,wafScope]))===explicitScope&&
  hash(fixture)==='7f79c00b46c9c71c5bda55c85d7c90b06652edced49b90aee77aa56f7631bcbb'&&
  'create '+policy.trim().replace(' { ',' ').slice(0,-2)===explicitCreate,'WAF_EXPLICIT_SCOPE');
 const ctx={TextDecoder,TextEncoder,atob,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
 async function review(mode,base,change,rollback,exit){
   const input=JSON.stringify({operation:'verify',mode,base,change,rollback,target,strict:true});
   const r=spawnSync(nativePath,['review','-'],{input,encoding:'utf8',env:{},timeout:15000,windowsHide:true});
   check(!r.error&&r.status===exit,'WAF_EXPLICIT_NATIVE');
   ctx.tx=null;
   await ctx.onmessage({data:{mode:mode==='transaction'?8:9,base,change,strict:true,target:target+'\n'+rollback,network:''}});
   const tx=ctx.tx;
   check(tx&&same(tx,JSON.parse(r.stdout))&&tx.strict&&tx.change_report.sha256.proposal===hash(change)&&
    tx.change_report.sha256.baseline===hash(base)&&tx.change_report.sha256.rollback===hash(rollback),'WAF_EXPLICIT_PARITY');
   return tx;
 }
 // Enabled is a second offline control. Only the exact disabled creation
 // and its inverse are exposed as commands for the attended fixture.
 for(const command of [explicitCreate,explicitCreate.replace('blocking-mode disabled','blocking-mode enabled')]){
  const tx=await review('transaction',empty,command,explicitDelete,0);
  check(tx.status==='PASS'&&tx.staged_count===1&&tx.change_report.decision==='READY_FOR_REVIEW'&&
   tx.rollback_gate.verified===true&&tx.manual_rollback.matches_baseline===true&&
   tx.generated_rollback.matches_baseline===true&&tx.generated_rollback.script===explicitDelete+'\n'&&
   tx.change_report.coverage_gaps===0&&tx.findings.length===0,'WAF_EXPLICIT_ROLLBACK');
 }
 const wrong=await review('transaction',empty,explicitCreate,'delete asm policy /Common/qa_other',1);
 check(wrong.status==='FAIL'&&wrong.rollback_gate.verified===false&&
  wrong.manual_rollback.matches_baseline===false,'WAF_EXPLICIT_WRONG_TARGET');

 // A full declaration over a pre-existing policy lacks strict coverage.
 // Keep this negative control separate from the detached transaction.
 const remove=['delete ltm virtual /Common/qa_service','delete ltm policy /Common/qa_enforce',
  'delete ltm pool /Common/qa_pool','delete ltm profile server-ssl /Common/qa_guard_tls',
  'delete ltm node /Common/qa_a','delete ltm node /Common/qa_b'].join('\n');
 const existing=await review('merge',empty+policy,fixture,remove,2);
 check(existing.change_report.decision==='BLOCK'&&existing.rollback_gate.verified===false&&
  existing.coverage.gaps.some(g=>g.object===object&&g.codes.includes('PARTIAL_MODEL')),'WAF_EXPLICIT_EXISTING');
 return {status:'OFFLINE_ONLY',scope:explicitScope,proposal:hash(explicitCreate),inverse:hash(explicitDelete),
  modeledRollback:true,existingPolicyMerge:'BLOCK',productionApproved:false,deploymentEnabled:false};
}
