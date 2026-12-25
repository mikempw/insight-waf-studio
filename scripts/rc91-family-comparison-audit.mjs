// Audit frozen pair and triple controls independently of the editor's
// builders. All live observations are forward merges on the original VEs.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {familyComparisons,serviceComparison} from '../public/rc91-service-comparison.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {profiles} from './rc91-matrix.mjs';
import {readReceipt,start} from './rc91-review-baseline.mjs';
import {editInspector} from './rc91-edit-replay.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const parts=['pairs','controls','triples','cover1','cover2','cover3','cover4','cover5','cover6'];
const header='control_group,control_index_zero_based,control_receipt_sha256,proposal_sha256,observed,code,original_modules,baseline_sha256,original_status,original_risk,choices,kind,comparison_group,comparison_index_zero_based,comparison_receipt_sha256,comparison_sha256,comparison_status,comparison_risk,inverse_sha256,steps';

function catalog(){
 const controls=new Map(),standards=new Set(),archive=new Map();
 for(const part of parts){
  const files=selectCases('rc88-full-asm-'+part),receipt=readReceipt(part);
  assert.equal(receipt.part,part);
  assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
  assert.deepEqual(receipt.reports.map(rows=>rows.length),[files.length,files.length]);
  assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],
   [true,true,false,false]);
  assert.equal(receipt.inputs,hash(JSON.stringify(files.map(f=>hash(f.text)))));
  const list=files.map(({index,module,text,sha256},i)=>{
   assert.equal(index,i);
   assert.equal(hash(text),sha256);
   return {part,i,module,text,sha256,reports:receipt.reports.map(rows=>rows[i])};
  });
  archive.set(part,list);
  for(const file of list){
   if(part==='pairs'||part!=='controls'&&file.i%2===0){
    assert.ok(!standards.has(file.sha256));
    standards.add(file.sha256);
    for(const outcome of file.reports)assert.deepEqual(outcome,[0,'ACCEPTED']);
    continue;
   }
   const pair=part==='controls';
   const standard=pair?archive.get('pairs')[file.i]:list[file.i-1];
   if(pair)assert.equal(file.module.replace(/\+missing-tls$/,''),standard.module);
   else{
    assert.match(file.module,/\/control-/);
    assert.equal(file.module.split('/')[0]+'/forward',standard.module);
   }
   for(const outcome of file.reports){
    if(outcome[1]==='SYNTAX_REJECTED')assert.deepEqual(outcome,[1,'SYNTAX_REJECTED']);
    else{
     assert.deepEqual(outcome.slice(0,2),[1,'MCPD_REJECTED']);
     assert.equal(outcome.length,3);
     assert.match(outcome[2],/^[0-9a-f]{8}$/);
    }
   }
   assert.equal(file.reports[0][1],file.reports[1][1]);
   const group=controls.get(file.sha256)??[];
   if(group.length){
    assert.equal(group.length,1);
    assert.equal(group[0].file.text,file.text);
    assert.deepEqual(group[0].file.reports,file.reports);
    assert.notEqual(group[0].standard.sha256,standard.sha256);
   }
   group.push({file,standard});
   controls.set(file.sha256,group);
  }
 }
 assert.equal(standards.size,969);
 for(const key of controls.keys())assert.ok(!standards.has(key));
 return controls;
}

// The bad object occupies one line. A replacement can include dependencies,
// but every surrounding declaration must remain intact and in order.
function kindFor(file,standard){
 const before=file.text.trimEnd().split('\n'),after=standard.text.trimEnd().split('\n');
 const at=before.findIndex((line,i)=>line!==after[i]);
 assert.ok(at>=0);
 const n=after.length-before.length+1;
 assert.ok(n>=0);
 assert.deepEqual(before.slice(at+1),after.slice(at+n));
 if(!n){
  assert.match(file.module,/missing-tls$/);
  assert.match(before[at],/^ltm profile client-ssl .*defaults-from \/Common\/rc91_missing /);
  return 'remove';
 }
 if(/^ltm virtual /.test(before[at]))return after[at].startsWith('ltm rule ')?'example':'repair';
 if(/^(?:ltm profile client-ssl|ltm lsn-pool|net vlan|sys url-db url-category) /.test(before[at]))return 'repair';
 assert.match(before[at],/^(?:apm aaa ldap|gtm wideip a|cm device-group|analytics global-settings|security firewall rule-list) /);
 return 'example';
}

async function noMatch(base,text,modules){
 assert.deepEqual(await familyComparisons(base,text,modules),[]);
 assert.equal(await serviceComparison(base,text,modules),null);
}

export async function familyComparisonAudit(native=false){
 await prepareFull();
 assert.deepEqual(profiles,['asm,ltm','apm,ltm']);
 const {inspect,target}=editInspector(native,'merge');
 const controls=catalog(),rows=[],collisions=[];
 const counts={PASS:0,REVIEW:0},risks={},kinds={};
 let steps=0,diagnosticDifferences=0;
 async function replay(base,modules,file,p){
  const tx=await inspect(base,file.text);
  const bound=await recordedMerge(base,file.text,modules,target,tx);
  const observation=file.reports[p];
  assert.ok(bound?.match&&!bound.eligible&&bound.record.exact&&!bound.record.conflict,file.module);
  assert.deepEqual([bound.record.modules,bound.record.baselineSha256,bound.record.proposalSha256,
   bound.record.native,bound.record.codes,bound.record.strict],
  [modules,hash(base),file.sha256,observation[1],observation.slice(2),tx.status],file.module);
  const accepted=observation[1]==='ACCEPTED';
  assert.equal(bound.comparison.decision,accepted?'ACCEPTED':'REJECTED');
  assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
  const risk=tx.change_report.decision;
  if(tx.status!=='PASS'){
   assert.equal(tx.status,accepted?'REVIEW':'FAIL',file.module);
   assert.equal(risk,'BLOCK');
   assert.equal(bound.blocked,true);
   assert.ok(!tx.generated_rollback.script);
   return {status:tx.status,risk,inverse:'',steps:0};
  }
  assert.ok(accepted);
  const script=tx.generated_rollback.script,lines=script.trimEnd().split('\n');
  assert.equal(tx.change_report.sha256.rollback,hash(script));
  assert.equal(lines.length,tx.generated_rollback.command_count);
  assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).sort());
  const full=await inspect(base,file.text,script);
  assert.ok(full.status==='PASS'&&full.rollback_gate.verified&&full.manual_rollback.matches_baseline);
  assert.equal(full.change_report.decision,risk);
  if(risk==='BLOCK')assert.equal(bound.blocked,true);
  for(const [i,line] of lines.entries()){
   for(const bad of [lines.toSpliced(i,1),lines.with(i,line+'_missing')]){
    const broken=await inspect(base,file.text,bad.join('\n')+'\n');
    assert.equal(broken.status,'FAIL',file.module);
    assert.ok(!broken.rollback_gate.verified&&!broken.manual_rollback.matches_baseline);
    assert.equal(broken.change_report.decision,'BLOCK');
   }
  }
  return {status:tx.status,risk,inverse:hash(script),steps:lines.length};
 }
 for(const group of controls.values()){
  const {file}=group[0];
  const expected=group.map(({standard})=>standard.sha256).sort();
  if(group.length===2){
   assert.deepEqual(group.map(({file,standard})=>kindFor(file,standard)),['remove','repair']);
   collisions.push(group.map(({file})=>file.part+'#'+file.i));
  }
  if(file.reports[0][2]!==file.reports[1][2])diagnosticDifferences+=group.length;
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   const rejected=await replay(base,modules,file,p);
   const choices=await familyComparisons(base,file.text,modules);
   assert.ok(Object.isFrozen(choices));
   assert.deepEqual(choices.map(c=>c.sha256).sort(),expected,file.module);
   const single=await serviceComparison(base,file.text,modules);
   assert.deepEqual(single,group.length===1?choices[0]:null,file.module);
   await noMatch(base,file.text+' ',modules);
   await noMatch(base,file.text.replace(' {','  {'),modules);
   await noMatch(base+'\n',file.text,modules);
   await noMatch(modeledBaseline(profiles[1-p]),file.text,modules);
   for(const {file:original,standard} of group){
    const item=choices.find(c=>c.sha256===standard.sha256);
    const kind=kindFor(original,standard);
    assert.ok(Object.isFrozen(item)&&item.family&&item.advice.trim());
    assert.deepEqual([item.kind,item.text],[kind,standard.text]);
    for(const k of ['eligible','nativeVerified','deploymentEnabled','rollbackVerified'])assert.equal(item[k],false);
    const result=await replay(base,modules,standard,p);
    assert.equal(item.strict,result.status);
    await noMatch(base,standard.text,modules);
    counts[result.status]++;
    risks[result.risk]=(risks[result.risk]??0)+1;
    kinds[kind]=(kinds[kind]??0)+1;
    steps+=result.steps;
    const [,outcome,code]=original.reports[p];
    rows.push([original.part,original.i,start.receiptPins[original.part],original.sha256,outcome,code??'',
     modules.replace(',','+'),hash(base),rejected.status,rejected.risk,choices.length,kind,
     standard.part,standard.i,start.receiptPins[standard.part],standard.sha256,result.status,result.risk,result.inverse,result.steps]);
   }
  }
 }
 const csv=[header,...rows.map(row=>row.join(','))].join('\n')+'\n';
 return {csv,summary:{proposals:controls.size,collisions,diagnosticDifferences,observations:rows.length,
  profiles:counts,risks,kinds,steps,digest:hash(csv),committedRecovery:false,deploymentEnabled:false}};
}

if(import.meta.main){
 const args=process.argv.slice(2);
 const {summary,csv}=await familyComparisonAudit(args.includes('--native'));
 if(args.includes('--csv'))writeFileSync(args[args.indexOf('--csv')+1],csv,{flag:'wx',mode:0o600});
 console.log(JSON.stringify(summary,null,2));
}
