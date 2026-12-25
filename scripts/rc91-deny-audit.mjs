// Compare fixed, paired Deny services. The comparison is a separate
// configuration and its modeled inverse cannot clear the original hold.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {accessComparison} from '../public/rc91-access-builder.mjs';
import {tlsstackPair} from '../public/rc91-tlsstack-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {editInspector} from './rc91-edit-replay.mjs';
import {profiles,readObservation,comparePart,predict} from './rc91-matrix.mjs';
import {checkRecorded} from './rc88-predict.mjs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const parts=['accessfix','tlsfix','accessprobe','access'];
const service=row=>row.module.split('/')[1].split('-')[0];
const protectedService=key=>key==='protected'||key==='waf';

export function matchRepeat(prior,repeat){
 const {part,inputs,worker,predictions}=prior;
 checkRecorded(repeat,prior.engine,{part,inputs,worker,predictions});
 assert.ok(repeat.started>prior.finished&&repeat.finished<=Date.now()&&repeat.evidence!==prior.evidence);
 assert.deepEqual(repeat.profiles.map(p=>p.modules),profiles);
 assert.deepEqual(repeat.reports,prior.reports);
}

async function control(part,row,sets){
 const key=service(row);
 if(part==='accessprobe'){
  // Preserve the independent sample. Never add it to the editor index.
  const target=sets[part][row.index-row.index%20];
  assert.equal(service(target),key);
  return [part,target];
 }
 if(part==='tlsfix'){
  const [reason,text]=tlsstackPair(row.text);
  assert.ok(reason);
  return [part,sets[part].find(r=>r.text===text)];
 }
 const alternatives=await Promise.all(profiles.map(modules=>
  accessComparison(modeledBaseline(modules),row.text,modules)));
 for(const alt of alternatives){
  assert.ok(alt&&!alt.eligible&&!alt.deploymentEnabled&&!alt.rollbackVerified);
  assert.equal(alt.sha256,hash(alt.text));
 }
 assert.equal(alternatives[0].text,alternatives[1].text);
 return ['accessfix',sets.accessfix.find(r=>r.text===alternatives[0].text)];
}

export async function denyAudit(native=false){
 await prepareFull();
 const {inspect}=editInspector(native,'merge');
 const {results}=await predict(parts,native);
 const sets={},receipts={},checked=new Map(),rows=[];
 const totals={accepted:0,rejected:0,warnings:0,missingGroup:0};
 const runs=JSON.parse(readFileSync('test/rc91-ve-deny-waf.json','utf8'));
 assert.deepEqual(runs.map(r=>r.part),parts);
 let end=0;
 for(const [i,part] of parts.entries()){
  const receipt=runs[i];
  assert.ok(receipt.started>end);
  end=receipt.finished;
  matchRepeat(await readObservation(part),receipt);
  const {unknown,disagreements,strictConflicts}=comparePart(results[i],receipt);
  assert.deepEqual([unknown,disagreements,strictConflicts],[[],[],[]]);
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  receipts[part]=receipt;
  sets[part]=selectCases('rc88-full-asm-'+part);
 }
 for(const part of parts)for(const row of sets[part]){
  const [,status,code]=receipts[part].reports[0][row.index];
  if(status==='ACCEPTED'){
   totals.accepted++;
   if(!row.module.endsWith('-wrong-ui'))continue;
   totals.missingGroup++;
  }else if(status==='MCPD_REJECTED')totals.rejected++;
  else {assert.equal(status,'APM_LOG_WARNING');totals.warnings++}
  const [other,candidate]=await control(part,row,sets);
  const key=service(row);
  assert.ok(candidate&&service(candidate)===key&&candidate.sha256!==row.sha256,row.module);
  assert.deepEqual(receipts[other].reports[0][candidate.index],[0,'ACCEPTED']);
  const modules=protectedService(key)?'apm,asm,ltm':'apm,ltm';
  if(!checked.has(candidate.sha256)){
   const base=modeledBaseline(modules);
   const tx=await inspect(base,candidate.text);
   assert.equal(tx.status,'PASS',candidate.module);
   assert.equal(tx.native_verified,false);
   assert.equal(tx.rollback_gate.verified,true);
   assert.equal(tx.change_report.decision,'BLOCK');
   assert.ok(tx.change_report.factors.some(f=>f.code==='APM_PAIR'&&f.points===80));
   const undo=tx.generated_rollback.script;
   const restored=await inspect(base,candidate.text,undo);
   assert.equal(restored.manual_rollback.matches_baseline,true);
   assert.equal(restored.rollback_gate.verified,true);
   assert.equal(restored.change_report.decision,'BLOCK');
   const lines=undo.trimEnd().split('\n');
   for(const [j,line] of lines.entries()){
    const incomplete=lines.filter((_,k)=>k!==j).join('\n')+'\n';
    const wrong=lines.with(j,line+'_missing').join('\n')+'\n';
    for(const script of [incomplete,wrong]){
     const failure=await inspect(base,candidate.text,script);
     assert.equal(failure.status,'FAIL');
     assert.equal(failure.rollback_gate.verified,false);
     assert.equal(failure.manual_rollback.matches_baseline,false);
    }
   }
   checked.set(candidate.sha256,{steps:lines.length,inverse:hash(undo),baseline:hash(base)});
  }
  const {steps,inverse,baseline}=checked.get(candidate.sha256);
  rows.push([part,row.index,row.sha256,status,code??'',other,candidate.index,candidate.sha256,
   modules.replaceAll(',','+'),baseline,inverse,steps,steps,'APM_PAIR','BLOCK']);
 }
 assert.deepEqual(totals,{accepted:56,rejected:120,warnings:3,missingGroup:3});
 assert.equal(rows.length,126);
 assert.equal(checked.size,8);
 const header='group,index_zero_based,proposal_sha256,original_result,code,comparison_group,comparison_index_zero_based,comparison_sha256,modeled_modules,baseline_sha256,inverse_sha256,omissions_blocked,wrong_targets_blocked,risk,deployment';
 const csv=[header,...rows.map(r=>r.join(','))].join('\n')+'\n';
 return {csv,summary:{...totals,comparisons:rows.length,distinctAlternatives:checked.size,
  commands:[...checked.values()].reduce((n,r)=>n+r.steps,0),digest:hash(csv),
  deploymentEnabled:false,committedRecovery:false,freshDeviceChecks:0}};
}
if(import.meta.main){
 const args=process.argv.slice(2),native=args[0]==='--native';
 if(native)args.shift();
 assert.ok(!args.length||args.length===2&&args[0]==='--csv'&&args[1]);
 const {summary,csv}=await denyAudit(native);
 if(args.length)writeFileSync(args[1],csv,{flag:'wx',mode:0o600});
 console.log(JSON.stringify(summary));
}
