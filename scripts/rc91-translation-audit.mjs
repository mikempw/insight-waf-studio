// Only archived configurations. The comparison never changes the original
// outcome, and its inverse is bound to the inventory that actually passed.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {profiles} from './rc91-matrix.mjs';
import {readReceipt} from './rc91-review-baseline.mjs';
import {editInspector} from './rc91-edit-replay.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
export const groups=['snat','persistence','holdout','novel'];
export async function translationAudit(native=false){
 await prepareFull();
 const {inspect,target}=editInspector(native,'merge');
 const accepted=new Map(),refused=[],inverses=new Map(),rows=[];
 for(const part of [...groups,'repairs']){
  const files=selectCases('rc88-full-asm-'+part),receipt=readReceipt(part);
  assert.equal(receipt.inputs,hash(JSON.stringify(files.map(row=>row.sha256))));
  assert.deepEqual(receipt.profiles.map(x=>x.modules),profiles);
  assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.deploymentEnabled&&!receipt.rollbackVerified);
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  for(const [i,file] of files.entries()){
   const report=receipt.reports[0][i],entry={part,i,...file};
   if(report[1]==='ACCEPTED'){
    assert.deepEqual(report,[0,'ACCEPTED']);
    assert.ok(!accepted.has(file.sha256));
    accepted.set(file.sha256,entry);
   }else{
    assert.notEqual(part,'repairs');
    assert.deepEqual(report.slice(0,2),[1,'MCPD_REJECTED']);
    refused.push({...entry,code:report[2]});
   }
  }
 }

 async function inverse(fixed,modules){
  const id=fixed.sha256+'/'+modules;
  if(inverses.has(id))return inverses.get(id);
  const base=modeledBaseline(modules),tx=await inspect(base,fixed.text);
  assert.equal(tx.status,'PASS',fixed.module);
  const undo=tx.generated_rollback.script;
  const full=await inspect(base,fixed.text,undo);
  assert.ok(tx.rollback_gate.verified&&full.rollback_gate.verified&&full.manual_rollback.matches_baseline);
  const risk=tx.change_report.decision;
  assert.equal(risk,full.change_report.decision);
  const missingAsm=modules==='apm,ltm'&&/^asm policy /m.test(fixed.text);
  for(const checked of [tx,full]){
   assert.deepEqual(checked.change_report.factors.filter(f=>f.code==='ASM_PROVISIONING').map(f=>f.points),
    missingAsm?[80]:[]);
   if(missingAsm)assert.equal(checked.change_report.decision,'BLOCK');
  }
  if(modules==='apm,asm,ltm'){
   assert.equal(risk,'BLOCK');
   assert.ok(full.change_report.factors.some(f=>f.code==='ACCESS_PROFILE_REVIEW'&&f.points===80));
  }
  const lines=undo.trimEnd().split('\n');
  assert.ok(lines.length>1);
  for(const [j,line] of lines.entries()){
   for(const broken of [lines.toSpliced(j,1),lines.with(j,line+'_absent')]){
    const result=await inspect(base,fixed.text,broken.join('\n')+'\n');
    assert.ok(result.status==='FAIL'&&!result.rollback_gate.verified&&result.change_report.decision==='BLOCK');
   }
  }
  const proof={steps:lines.length,sha256:hash(undo),risk};
  inverses.set(id,proof);
  return proof;
 }

 const counts={PASS:0,REVIEW:0};
 for(const original of refused){
  let compared;
  for(const modules of profiles){
   const base=modeledBaseline(modules),tx=await inspect(base,original.text);
   assert.ok(tx.status==='FAIL'&&!tx.rollback_gate.verified&&tx.change_report.decision==='BLOCK');
   const alt=await serviceComparison(base,original.text,modules);
   assert.ok(alt&&Object.isFrozen(alt)&&!alt.eligible&&!alt.deploymentEnabled&&!alt.rollbackVerified,original.module);
   const fixed=accepted.get(alt.sha256);
   assert.ok(fixed&&fixed.text===alt.text&&(!compared||fixed===compared));
   compared=fixed;
   const varied=['novel','holdout'].includes(original.part);
   assert.equal(fixed.part,varied?'repairs':original.part);
   if(varied)assert.equal(fixed.module,'repairs/'+original.module.split('/')[1]+'-repair');
   const t=await inspect(base,fixed.text),lab=await recordedMerge(base,fixed.text,modules,target,t);
   assert.ok(lab?.match&&lab.comparison.decision==='ACCEPTED'&&lab.record.proposalSha256===alt.sha256);
   assert.equal(t.status,alt.strict);
   assert.equal(t.rollback_gate.verified,t.status==='PASS');
   counts[t.status]++;
   const inventory=t.status==='PASS'?modules:'apm,asm,ltm';
   const proof=await inverse(fixed,inventory);
   rows.push([original.part,original.i,original.sha256,original.code,modules.replace(',','+'),
    fixed.part,fixed.i,alt.sha256,t.status,inventory.replaceAll(',','+'),proof.sha256,
    proof.steps,proof.risk,'BLOCK']);
   assert.equal(await serviceComparison(base,original.text+' ',modules),null);
   assert.equal(await serviceComparison(base+'\n',original.text,modules),null);
   assert.equal(await serviceComparison(base,fixed.text,modules),null);
  }
 }
 const csv=['group,index_zero_based,proposal_sha256,refusal,original_modules,comparison_group,comparison_index_zero_based,comparison_sha256,comparison_status,modeled_modules,comparison_inverse_sha256,steps,comparison_risk,original_deployment',
  ...rows.map(row=>row.join(','))].join('\n')+'\n';
 return {csv,summary:{rejected:refused.length,profiles:counts,distinctInverses:inverses.size,
  steps:[...inverses.values()].reduce((n,x)=>n+x.steps,0),digest:hash(csv),committedRecovery:false,deploymentEnabled:false}};
}

if(import.meta.main){
 const args=process.argv.slice(2);
 const {summary,csv}=await translationAudit(args.includes('--native'));
 if(args.includes('--csv'))writeFileSync(args[args.indexOf('--csv')+1],csv,{flag:'wx',mode:0o600});
 console.log(JSON.stringify(summary,null,2));
}
