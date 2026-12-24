import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {serviceFixes,generateServiceFix,ltmAlternative} from '../public/rc88-service-fixes.mjs';
import {boundRecovery,combinedMonitorWarning,combinedConstraint} from '../public/rollback-evidence.mjs';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {ltmBatches} from './rc91-ltm-batches.mjs';
import {ltmScript,vectors,confirmLtm,checkLtmReceipt} from './rc91-ltm-trial.mjs';
import live from './rc91-ve-ltm.json' with {type:'json'};

test('paired LTM receipt matches the exact trial and both VEs rejected only monitor controls',()=>{
 checkLtmReceipt(live);
 const cases=vectors();
 const missing=cases.filter(v=>v.monitor).map(v=>v.id);
 assert.equal(missing.length,9);
 assert.deepEqual(live.rejected,[missing,missing]);
 assert.equal(2*(cases.length-missing.length),140);
 assert.ok(cases.some(v=>v.id==='alternative-1-builtinundo'&&!v.monitor));
 for(const edit of [r=>r.suite='other',r=>r.profiles.reverse(),r=>r.rejected[0].reverse(),
  r=>r.rollbackVerified=true,r=>r.vectorDigest='other']){
  const changed=structuredClone(live);
  edit(changed);
  assert.throws(()=>checkLtmReceipt(changed));
 }
});

const sha=s=>createHash('sha256').update(s).digest('hex');
const {rows,suite}=ltmBatches();

test('LTM trial accepts no operations or inputs from clients and uses only validation and discard',()=>{
 const call=JSON.parse(request88('ltm-rc91').trim().split('\n').at(-1));
 assert.deepEqual(call.params,{name:'bigip_lab_ltm_rc91',arguments:{}});
 assert.equal(isInspection('ltm91'),true);
 assert.throws(()=>ltmBatches('custom'));
 assert.throws(()=>request88('ltm-rc91 --commit'));
 const script=ltmScript();
 if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:script}).status,0);
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.ok(!/save sys|load sys|commit cli/.test(script));
});

test('both original and corrected projections are bound to the exact archived reviews',async()=>{
 const entries=await reviewOptions();
 const fixed=vectors().filter(v=>v.id.startsWith('alternative-'));
 assert.equal(serviceFixes.length,47);
 for(const input of [0,3,5,14,24,35,53,'4',-1])assert.equal(ltmAlternative(input),null);
 assert.equal(ltmAlternative(1,{}),null);
 for(const r of rows){
  const matched=entries.filter(item=>item.hash===r.sha256);
  assert.equal(matched.length,1);
  assert.equal(matched[0].profile,'asm,ltm');
  assert.equal(matched[0].service.index,r.index);
  assert.equal(sha(generateServiceFix(r.index).original),r.sha256);
  const sample=ltmAlternative(r.index);
  assert.equal(sample.deploymentEnabled,false);
  assert.equal(sample.builtin,r.index<3);
  const matches=fixed.filter(v=>v.commands.join('\n')===sample.change);
  assert.equal(matches.length,1);
  assert.ok(!sample.change.includes('qa_health'));
 }
});

test('persistence, monitor, threshold and rate corrections restore the modeled state and require every inverse',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const fixes=new Set();
 const base='sys global-settings { hostname lab.example.invalid }\n',target='17.5.1.6';
 for(const r of rows){
  const f=generateServiceFix(r.index);
  const original=r.forward.join('\n'),change=original.replace(f.before,f.after);
  assert.notEqual(original,change);
  fixes.add(change);
  const run=async (proposal,undo)=>{
   ctx.result=null;
   await ctx.onmessage({data:{mode:undo?8:7,strict:true,network:'',base,change:proposal,
    target:undo?target+'\n'+undo:target}});
   return ctx.result;
  };
  const held=await run(original,r.undo.join('\n'));
  assert.equal(held.status,'REVIEW');
  assert.equal(held.rollback_gate.verified,false);
  assert.equal(held.manual_rollback.matches_baseline,true);
  const corrected=await run(change);
  assert.equal(await boundRecovery(corrected,base,change),true);
  assert.equal(corrected.generated_rollback.script,r.undo.join('\n')+'\n');
  assert.equal(combinedConstraint(corrected)?.nativeCode,r.index<=2?'01020036':undefined);
  assert.equal(await boundRecovery(corrected,base,original),false);
  for(let i=0;i<r.undo.length;i++){
   const broken=await run(change,r.undo.filter((_,j)=>j!==i).join('\n'));
   assert.equal(broken.rollback_gate.verified,false);
   assert.equal(broken.manual_rollback.matches_baseline,false);
  }
 }
 assert.equal(fixes.size,5);
});

test('monitor warning matches the created monitor across CLI spellings but never crosses transactions',()=>{
 const add='create ltm monitor https /Common/qa_health defaults-from /Common/https interval 5 timeout 16';
 const del='delete ltm monitor https qa_health';
 for(const separator of ['\n',';','\r\n']){
  for(const undo of [del,'delete /ltm monitor https "/Common/qa_health"','tmsh '+del])
   assert.equal(combinedMonitorWarning(add+separator+undo),true);
 }
 for(const sample of [null,add,del,del+';'+add,add+';'+del+'2',add+';'+del.replace('https','http'),
  add+';submit cli transaction;'+del,add+';delete /cli transaction;'+del,
  add+';'+del.replace('qa_health','/Other/qa_health')])assert.equal(combinedMonitorWarning(sample),false);
});

test('truncated, reordered and unknown VE results cannot produce a clean report',()=>{
 const snapshot='fixture',lines=['PTY '+snapshot,...vectors().map(r=>'DISCARDED '+r.id),'UNCHANGED',''];
 const parse=list=>confirmLtm(list.join('\n'),snapshot);
 assert.deepEqual(parse(lines),[]);
 for(const broken of [lines.slice(0,-1),lines.slice(1),lines.toReversed(),[...lines,''],
  lines.with(1,'FAILED original-1-forward SUBMIT'),lines.with(2,'REJECTED original-1-combined MCPD_01020036_3_NODE_MISSING'),
  lines.with(1,'REJECTED original-1-forward MCPD_01020036_3_MONITOR_MISSING')])assert.throws(()=>parse(broken));
 assert.deepEqual(parse(lines.with(2,'REJECTED original-1-combined MCPD_01020036_3_MONITOR_MISSING')),['original-1-combined']);
});
