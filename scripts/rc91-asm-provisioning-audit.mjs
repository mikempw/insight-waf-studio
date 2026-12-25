// File acceptance, the TMSH namespace probe and a local restoration are
// independent observations. None establishes deployed WAF behavior.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {checkSharedReceipt} from '../test/rc91-protocol-trial.mjs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {start,readReceipt} from './rc91-review-baseline.mjs';
import {editInspector} from './rc91-edit-replay.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const profiles=['asm,ltm','apm,ltm'],bases=profiles.map(m=>modeledBaseline(m));
const probePin='a6609bb7973cad16f9eece94c34e10de8c0de8df66d5c0b42613770b646e4bdd';
const header='group,index_zero_based,receipt_sha256,occurrences,receipt_set_sha256,proposal_sha256,modules,baseline_sha256,forward_observation,namespace_receipt_sha256,asm_list_result,strict_status,inverse_sha256,steps,created_policies,risk,asm_provisioning_points';

function namespaceChecks(){
 const raw=readFileSync(new URL('../test/rc91-ve-shared.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),probePin);
 const receipt=checkSharedReceipt(JSON.parse(raw));
 assert.deepEqual(receipt.profiles,profiles);
 assert.deepEqual([receipt.version,receipt.build,receipt.status,receipt.validationOnly,
  receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],['17.5.1.6','0.0.25','HOLD',true,true,false,false]);
 const results=receipt.reports.map(report=>{
  const probe=report.namespaces.filter(([name])=>name==='asm-policy');
  assert.equal(probe.length,1);
  return probe[0][1];
 });
 assert.deepEqual(results,['OK','UNEXPECTED']);
 return results;
}

function policyCreates(tx){
 return tx.changes.filter(c=>c.action==='create'&&c.object.startsWith('asm policy ')).map(c=>c.object);
}
function checkRisk(asm,apm,label){
 assert.ok(!asm.change_report.factors.some(f=>f.code==='ASM_PROVISIONING'),label);
 const extra=apm.change_report.factors.filter(f=>f.code==='ASM_PROVISIONING');
 assert.equal(extra.length,1,label);
 assert.equal(extra[0].points,80,label);
 assert.match(extra[0].reason,/ASM provisioning/i);
 assert.match(extra[0].reason,/list ASM policies/i);
 assert.equal(apm.change_report.decision,'BLOCK',label);
 // Keep every independent risk, including an already blocked backend.
 assert.deepEqual(apm.change_report.factors.filter(f=>f.code!=='ASM_PROVISIONING'),asm.change_report.factors,label);
 assert.deepEqual(apm.generated_rollback,asm.generated_rollback,label);
}

// Replay ONLY original profiles. Collect duplicates before selecting passes
// so no second occurrence can conceal a contradictory forward result.
async function archive(inspect){
 await prepareFull();
 const groups=new Map();
 for(const {part} of start.results){
  const cases=selectCases('rc88-full-asm-'+part),receipt=readReceipt(part);
  assert.equal(receipt.inputs,hash(JSON.stringify(cases.map(c=>hash(c.text)))));
  assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
  assert.deepEqual([receipt.part,receipt.version,receipt.build,receipt.validationOnly,receipt.unchanged,
   receipt.rollbackVerified,receipt.deploymentEnabled],[part,'17.5.1.6','0.0.25',true,true,false,false]);
  for(const [index,{text}] of cases.entries()){
   if(!/^asm policy /m.test(text))continue;
   const group=groups.get(text)??[];
   group.push({part,index,pin:start.receiptPins[part],reports:receipt.reports.map(r=>r[index])});
   groups.set(text,group);
  }
 }
 const passes=[];
 for(const [text,group] of groups){
  const tx=await inspect(bases[1],text);
  if(tx.status!=='PASS')continue;
  assert.ok(policyCreates(tx).length>0);
  for(const row of group)assert.deepEqual(row.reports,[[0,'ACCEPTED'],[0,'ACCEPTED']]);
  passes.push({text,group,tx});
 }
 return passes;
}

async function verifyInverse(inspect,base,text,tx,label){
 const {script,command_count}=tx.generated_rollback;
 const lines=script.trimEnd().split('\n');
 assert.equal(command_count,lines.length,label);
 assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).sort(),label);
 assert.equal(tx.change_report.sha256.rollback,hash(script),label);
 assert.ok(tx.rollback_gate.verified&&tx.generated_rollback.matches_baseline,label);
 assert.equal(tx.generated_rollback.native_verified,false,label);
 const full=await inspect(base,text,script);
 assert.ok(full.status==='PASS'&&full.rollback_gate.verified&&full.manual_rollback.matches_baseline,label);
 assert.equal(full.rollback_gate.source,'supplied',label);
 assert.deepEqual(full.manual_rollback.residual_objects,[],label);
 assert.equal(full.change_report.decision,tx.change_report.decision,label);
 assert.deepEqual(full.change_report.factors,tx.change_report.factors,label);
 for(const [i,line] of lines.entries()){
  for(const broken of [lines.toSpliced(i,1),lines.with(i,line+'_absent')]){
   const bad=await inspect(base,text,broken.join('\n')+'\n');
   assert.equal(bad.status,broken.length?'FAIL':'ERROR',label+' '+i);
   assert.equal(bad.rollback_gate.verified,false,label);
   assert.equal(bad.change_report.decision,'BLOCK',label);
   assert.notEqual(bad.manual_rollback.matches_baseline,true,label);
  }
 }
}

export async function asmProvisioningAudit(native=false){
 const probe=namespaceChecks(),wasm=editInspector(false,'merge');
 const {inspect,target}=native?editInspector(true,'merge'):wasm;
 const passes=await archive(wasm.inspect),rows=[];
 const risks=profiles.map(()=>({})),ids=[];
 let policies=0,steps=0,occurrences=0;
 for(const {text,group,tx} of passes){
  const {part,index,pin}=group[0],label=part+'#'+index;
  const reports=[await inspect(bases[0],text),native?await inspect(bases[1],text):tx];
  const id=hash(text),names=policyCreates(tx);
  ids.push(id);
  occurrences+=group.length;
  policies+=names.length;
  steps+=tx.generated_rollback.command_count;
  checkRisk(...reports,label);
  const aliases=hash(JSON.stringify(group.map(g=>[g.part,g.index,g.pin])));
  for(const [p,modules] of profiles.entries()){
   const base=bases[p],report=reports[p];
   assert.equal(report.status,'PASS',label);
   assert.deepEqual(policyCreates(report),names,label);
   const evidence=await recordedMerge(base,text,modules,target,report);
   assert.ok(evidence?.match&&!evidence.eligible&&evidence.record.exact&&!evidence.record.conflict,label);
   assert.deepEqual([evidence.record.proposalSha256,evidence.record.baselineSha256,evidence.record.modules,
    evidence.record.native,evidence.record.codes,evidence.record.strict],[id,hash(base),modules,'ACCEPTED',[],'PASS'],label);
   const risk=report.change_report.decision;
   risks[p][risk]=(risks[p][risk]??0)+1;
   assert.equal(evidence.blocked,risk==='BLOCK',label);
   assert.equal(evidence.comparison.reason,risk==='BLOCK'?'RISK_BLOCK':'RECORDED_ACCEPTANCE',label);
   await verifyInverse(inspect,base,text,report,label);
   const points=report.change_report.factors.find(f=>f.code==='ASM_PROVISIONING')?.points??0;
   rows.push([part,index,pin,group.length,aliases,id,modules.replace(',','+'),hash(base),'ACCEPTED',probePin,
    probe[p],report.status,report.change_report.sha256.rollback,report.generated_rollback.command_count,names.length,risk,points]);
  }
 }
 const csv=[header,...rows.map(row=>row.join(','))].join('\n')+'\n';
 return {csv,summary:{proposals:passes.length,occurrences,policies,observations:rows.length,stepsPerProfile:steps,
  risks,proposalDigest:hash(JSON.stringify(ids.sort())),digest:hash(csv),committedRecovery:false,deploymentEnabled:false}};
}

// Account for each change to a prior comparison CSV. Only an independently
// replayed provisioning block may differ, and only in the risk column.
export async function verifyProvisioningDelta(csv,priorDigest){
 await prepareFull();
 const {inspect}=editInspector(false,'merge');
 const [fields,...rows]=csv.trimEnd().split('\n').map(s=>s.split(','));
 const column=name=>{
  const i=fields.indexOf(name);
  assert.ok(i>=0,name);
  return i;
 };
 const modules=column(fields.includes('modules')?'modules':'original_modules');
 const group=column('comparison_group'),index=column('comparison_index_zero_based');
 const digest=column('comparison_sha256'),status=column('comparison_status'),risk=column('comparison_risk');
 const cache=new Map(),changes={};
 for(const row of rows){
  if(row[modules]!=='apm+ltm'||row[status]!=='PASS')continue;
  const {text}=selectCases('rc88-full-asm-'+row[group])[Number(row[index])];
  assert.equal(hash(text),row[digest]);
  if(!/^asm policy /m.test(text))continue;
  if(!cache.has(text)){
   const asm=await inspect(bases[0],text),apm=await inspect(bases[1],text);
   assert.ok(asm.status==='PASS'&&apm.status==='PASS'&&policyCreates(apm).length);
   checkRisk(asm,apm,row[digest]);
   cache.set(text,asm.change_report.decision);
  }
  assert.equal(row[risk],'BLOCK');
  const before=cache.get(text);
  if(before!=='BLOCK')changes[before]=(changes[before]??0)+1;
  row[risk]=before;
 }
 assert.equal(hash([fields,...rows].map(row=>row.join(',')).join('\n')+'\n'),priorDigest);
 return changes;
}

if(import.meta.main){
 const args=process.argv.slice(2);
 const {summary,csv}=await asmProvisioningAudit(args.includes('--native'));
 if(args.includes('--csv'))writeFileSync(args[args.indexOf('--csv')+1],csv,{flag:'wx',mode:0o600});
 console.log(JSON.stringify(summary,null,2));
}
