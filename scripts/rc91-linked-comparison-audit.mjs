// Only the pinned forward observations below are appliance evidence.
// Every inverse is replayed locally and only on its own original inventory.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {selectCases} from '../test/ve-corpus.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {linkedRows} from './rc91-comparison-index.mjs';
import {start,readReceipt} from './rc91-review-baseline.mjs';
import {editInspector} from './rc91-edit-replay.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const header='source,index_zero_based,receipt_sha256,proposal_sha256,observed,code,modules,baseline_sha256,original_status,original_risk,comparison_group,comparison_index_zero_based,comparison_receipt_sha256,comparison_sha256,comparison_status,comparison_risk,inverse_sha256,steps,advice_sha256';

function receipts(){
 const archive=new Map();
 for(const {part} of start.results){
  const r=readReceipt(part),files=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(r.profiles.map(p=>p.modules),start.profiles);
  assert.equal(r.inputs,hash(JSON.stringify(files.map(f=>hash(f.text)))));
  assert.ok(r.unchanged&&r.validationOnly&&!r.deploymentEnabled&&!r.rollbackVerified);
  for(const [i,file] of files.entries()){
   const group=archive.get(file.text)??[];
   const reports=r.reports.map(list=>list[i]);
   group.push({part,i,reports});
   archive.set(file.text,group);
  }
 }
 return archive;
}

function blocked(tx,label){
 assert.equal(tx.change_report.decision,'BLOCK',label);
 assert.equal(tx.rollback_gate.verified,false,label);
}
async function inverse(inspect,base,text,tx,label){
 const script=tx.generated_rollback.script;
 assert.ok(tx.rollback_gate.verified&&tx.generated_rollback.matches_baseline,label);
 assert.equal(tx.change_report.sha256.rollback,hash(script),label);
 const lines=script.trimEnd().split('\n');
 assert.equal(tx.generated_rollback.command_count,lines.length,label);
 assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).sort(),label);
 const replay=await inspect(base,text,script);
 assert.equal(replay.status,'PASS',label);
 assert.ok(replay.rollback_gate.verified&&replay.manual_rollback.matches_baseline,label);
 assert.equal(replay.change_report.decision,tx.change_report.decision,label);
 for(const [i,line] of lines.entries()){
  for(const bad of [lines.toSpliced(i,1),lines.with(i,line+'_missing')]){
   // A newline forces supplied rollback mode even for an empty plan.
   const broken=await inspect(base,text,bad.join('\n')+'\n');
   blocked(broken,label);
   assert.equal(broken.status,bad.length?'FAIL':'ERROR',label);
   assert.notEqual(broken.manual_rollback.matches_baseline,true,label);
  }
 }
 return {sha256:hash(script),steps:lines.length};
}

export async function linkedComparisonAudit(native=false){
 const proposals=await linkedRows(),archive=receipts();
 const {inspect,target}=editInspector(native,'merge');
 assert.deepEqual(start.profiles,['asm,ltm','apm,ltm']);
 const seen=new Set(),alternatives=new Map(),rows=[];
 const refusals={},statuses={PASS:0,REVIEW:0},risks={};
 let diagnosticDifferences=0,inverses=0,steps=0;
 async function replay(base,modules,text,file,p,accepted){
  const label=file.part+'#'+file.i+' '+modules;
  const tx=await inspect(base,text);
  const result=await recordedMerge(base,text,modules,target,tx);
  const obs=file.reports[p];
  assert.ok(result?.match&&result.record.exact&&!result.record.conflict&&!result.eligible,label);
  assert.deepEqual([result.record.modules,result.record.baselineSha256,result.record.proposalSha256,
   result.record.native,result.record.codes,result.record.strict],
  [modules,hash(base),hash(text),obs[1],obs.slice(2),tx.status],label);
  assert.equal(result.comparison.decision,accepted?'ACCEPTED':'REJECTED',label);
  const risk=tx.change_report.decision;
  if(risk==='BLOCK')assert.equal(result.blocked,true,label);
  if(tx.status!=='PASS'){
   blocked(tx,label);
   assert.equal(tx.status,accepted?'REVIEW':'FAIL',label);
   assert.ok(!tx.generated_rollback.script,label);
   return {status:tx.status,risk,sha256:'',steps:0};
  }
  assert.ok(accepted,label);
  const proof=await inverse(inspect,base,text,tx,label);
  steps+=proof.steps;
  inverses++;
  return {status:tx.status,risk,...proof};
 }
 for(const {part,index,change,text,advice} of proposals){
  const label=part+'#'+index;
  assert.ok(!seen.has(change)&&text!==change,label);
  seen.add(change);
  const sources=archive.get(change),refs=archive.get(text);
  const source=sources.find(row=>String(row.part)===String(part)&&row.i===index);
  assert.ok(source,label);
  for(const row of sources)assert.deepEqual(row.reports,source.reports,label);
  for(const row of refs)for(const obs of row.reports)assert.deepEqual(obs,[0,'ACCEPTED'],label);
  const ref=refs.find(row=>row.part===source.part)??refs[0];
  if(source.reports[0][2]!==source.reports[1][2])diagnosticDifferences++;
  const original=hash(change),comparison=hash(text);
  for(const [p,modules] of start.profiles.entries()){
   const base=modeledBaseline(modules),[exit,outcome,code]=source.reports[p];
   assert.equal(exit,1,label);
   assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(outcome));
   refusals[outcome]=(refusals[outcome]??0)+1;
   const rejected=await replay(base,modules,change,source,p,false);
   const item=await serviceComparison(base,change,modules);
   assert.ok(item?.linked&&Object.isFrozen(item),label);
   assert.deepEqual([item.text,item.sha256,item.advice],[text,comparison,advice],label);
   for(const key of ['eligible','nativeVerified','deploymentEnabled','rollbackVerified'])assert.equal(item[key],false,label);
   assert.equal(await serviceComparison(base,change+' ',modules),null,label);
   assert.equal(await serviceComparison(base+'\n',change,modules),null,label);
   assert.equal(await serviceComparison(modeledBaseline(start.profiles[1-p]),change,modules),null,label);
   const id=modules+'/'+comparison;
   if(!alternatives.has(id)){
    assert.equal(await serviceComparison(base,text,modules),null,label);
    alternatives.set(id,await replay(base,modules,text,ref,p,true));
   }
   const result=alternatives.get(id);
   assert.equal(item.strict,result.status,label);
   statuses[result.status]++;
   risks[result.risk]=(risks[result.risk]??0)+1;
   rows.push([part,index,start.receiptPins[part],original,outcome,code??'',modules.replace(',','+'),
    hash(base),rejected.status,rejected.risk,ref.part,ref.i,start.receiptPins[ref.part],comparison,
    result.status,result.risk,result.sha256,result.steps,hash(advice)]);
  }
 }
 const csv=[header,...rows.map(r=>r.join(','))].join('\n')+'\n';
 return {csv,summary:{proposals:seen.size,observations:rows.length,alternatives:alternatives.size/2,
  diagnosticDifferences,refusals,statuses,risks,inverses,steps,digest:hash(csv),
  committedRecovery:false,deploymentEnabled:false}};
}

if(import.meta.main){
 const args=process.argv.slice(2);
 const {summary,csv}=await linkedComparisonAudit(args.includes('--native'));
 if(args.includes('--csv'))writeFileSync(args[args.indexOf('--csv')+1],csv,{flag:'wx',mode:0o600});
 console.log(JSON.stringify(summary,null,2));
}
