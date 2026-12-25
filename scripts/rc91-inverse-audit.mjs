// Exhaustive inverse controls over existing paired inputs only. Emit hashes,
// statuses and counts. Never export a declaration, rollback or credential.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {start,readReceipt} from './rc91-review-baseline.mjs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
import extended from '../public/rc91-extended-data.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const version='17.5.1.6';
const headers=['group','index_zero_based','proposal_sha256','modules','baseline_sha256','recorded',
 'strict','risk','findings','replay','inverse_sha256','omissions_blocked','wrong_targets_blocked','receipt_sha256'];

export async function inverseControls(tx,script,run){
 const verified=tx.status==='PASS';
 assert.ok(verified||tx.status==='REVIEW');
 const full=await run(script);
 assert.equal(full.status,tx.status);
 assert.equal(full.manual_rollback?.matches_baseline,true);
 assert.equal(full.rollback_gate.verified,verified);
 assert.equal(full.native_verified,false);
 const lines=script.trimEnd().split('\n');
 assert.ok(lines.every(line=>line.trim()));
 async function negative(steps){
  const bad=await run(steps.join('\n')+'\n');
  if(!steps.length){
   assert.equal(bad.status,'ERROR');
   assert.ok(bad.findings.some(f=>f.code==='INPUT'));
  }else assert.ok(['FAIL','REVIEW'].includes(bad.status));
  assert.equal(bad.rollback_gate.source,'supplied');
  assert.equal(bad.rollback_gate.verified,false);
  assert.notEqual(bad.manual_rollback?.matches_baseline,true);
  assert.equal(bad.native_verified,false);
 }
 for(let j=0;j<lines.length;j++)await negative(lines.filter((_,k)=>k!==j));
 const index=lines.findIndex(l=>l.startsWith('delete ')&&l.includes('/Common/'));
 if(index>=0)await negative(lines.with(index,lines[index].replace('/Common/','/Common/missing_control_')));
 else if(!verified)await negative(lines.with(0,lines[0]+'_wrong'));
 return {omissions:lines.length,wrong:Number(index>=0||!verified)};
}

// A partial rebuild would silently classify structural rehearsals as missing.
export function checkAuditIndexes(src,primary=matrix,supplement=extended){
 const digest=hash(src);
 assert.equal(primary.activeStrictWorker,digest,'Rebuild the matrix index before the inverse audit');
 assert.equal(supplement.activeStrictWorker,digest,'Rebuild the extended index before the inverse audit');
}

// The pinned fixtures declare new objects. Several access probes declare dependencies late.
// Reverse whole object identities, never body lines (one includes an iRule).
// Do not offer a script to the editor or add holdouts to the runtime index.
export async function warningControls(part,i,modules,tx,run){
 return pinnedControls(part,i,modules,tx,run,false);
}

export async function accessProbeControls(i,modules,tx,run){
 return pinnedControls('accessprobe',i,modules,tx,run,true);
}

async function pinnedControls(part,i,modules,tx,run,probe){
 const receipt=readReceipt(part);
 const inputs=selectCases('rc88-full-asm-'+part);
 assert.equal(hash(JSON.stringify(inputs.map(row=>row.sha256))),receipt.inputs);
 const {text,sha256}=inputs[i];
 assert.equal(hash(text),sha256);
 assert.equal(tx.change_report.sha256.proposal,sha256);
 assert.ok(start.profiles.includes(modules));
 assert.equal(tx.change_report.sha256.baseline,hash(modeledBaseline(modules)));
 const outcome=receipt.reports[0][i][1];
 const code={MONITOR_WARNING:'MONITOR_TIMING',APM_LOG_WARNING:'ACCESS_LOG_DEFAULT'}[outcome];
 const required=probe?['ACCESS_PROFILE_REVIEW',modules==='asm,ltm'?'APM_BASELINE':'APM_PAIR']:[code];
 if(probe){
  assert.equal(outcome,'ACCEPTED');
  if(text.includes('asm policy '))required.push('WAF_ATTACHMENT_SCOPE');
 }else assert.ok(code);
 const assertHeld=report=>{
  for(const key of required)assert.ok(report.findings.some(f=>f.code===key&&f.level==='REVIEW'));
 };
 for(const peer of receipt.reports)assert.deepEqual(peer[i],[0,outcome]);
 assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.deploymentEnabled],[true,true,false]);
 assert.deepEqual([tx.status,tx.forward_status,tx.strict,tx.native_verified,tx.rollback_gate.verified,
  tx.change_report.decision],['REVIEW','REVIEW',true,false,false,'BLOCK']);
 assertHeld(tx);
 const objects=Array.from(tx.changes,c=>c.object);
 assert.ok(objects.length>1&&new Set(objects).size===objects.length);
 assert.ok(tx.changes.every(c=>c.action==='create'));
 assert.equal(tx.result_objects,tx.baseline_objects+objects.length);
 const order=objects.map(name=>{
  assert.match(name,/^[a-z0-9 -]+ \/Common\/[a-zA-Z0-9_-]+$/);
  const token='\n'+name+' {',source='\n'+text;
  const index=source.indexOf(token);
  assert.ok(index>=0&&source.lastIndexOf(token)===index);
  return {index,name};
 }).sort((a,b)=>b.index-a.index);
 if(probe){
  // All references in these pinned declarations are absolute paths. Order
  // consumers before every referenced provider, including late definitions.
  const pending=order.splice(0);
  const path=o=>o.name.slice(o.name.indexOf('/Common/'));
  assert.equal(new Set(pending.map(path)).size,pending.length);
  for(const entry of pending){
   const body=text.slice(entry.index+entry.name.length).split('\n',1)[0];
   entry.refs=new Set(body.match(/\/Common\/[a-zA-Z0-9_.-]+/g));
  }
  while(pending.length){
   const index=pending.findIndex(obj=>!pending.some(other=>other.refs.has(path(obj))));
   assert.ok(index>=0,'Circular reference in pinned access service');
   order.push(...pending.splice(index,1));
  }
 }
 const script=order.map(o=>'delete '+o.name+'\n').join('');
 const controls=await inverseControls(tx,script,async undo=>{
  const report=await run(undo);
  const full=undo===script;
  const manual=report.manual_rollback;
  assert.deepEqual([report.change_report.sha256.proposal,report.change_report.sha256.baseline,
   report.change_report.sha256.rollback],[sha256,tx.change_report.sha256.baseline,hash(undo)]);
  assert.deepEqual([report.status,report.forward_status,report.strict,report.rollback_gate.source,
   report.change_report.decision,manual.matches_baseline],[full?'REVIEW':'FAIL','REVIEW',true,'supplied','BLOCK',full]);
  assertHeld(report);
  assert.equal(manual.steps.length,undo.trimEnd().split('\n').length);
  if(full){
   assert.ok(Array.isArray(manual.residual_objects)&&manual.residual_objects.length===0);
   assert.deepEqual(Array.from(manual.steps,s=>[s.status,s.action,s.object]),order.map(o=>['STAGED','delete',o.name]));
  }else{
   const remaining=order.find(o=>!undo.split('\n').includes('delete '+o.name));
   assert.ok(remaining&&manual.residual_objects.includes(remaining.name));
   assert.ok(report.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'&&f.level==='FAIL'));
  }
  return report;
 });
 return {...controls,inverse:hash(script)};
}

export async function inverseAudit(csvPath){
 await prepareFull();
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 const src=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 checkAuditIndexes(src);
 runInNewContext(src,ctx);
 const rows=[],seen=new Map();
 const controls=()=>({scripts:0,omissions:0,wrong:0});
 const stats={strict:controls(),structural:controls(),warnings:controls(),probes:controls(),heldWithoutScript:0,refused:0};
 for(const {part} of start.results){
  const receipt=readReceipt(part);
  assert.deepEqual(receipt.profiles.map(x=>x.modules),start.profiles);
  assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.deploymentEnabled],[true,true,false]);
  const inputs=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(inputs,selectCases('rc88-full-apm-'+part));
  for(const [i,{sha256,text:change}] of inputs.entries()){
   assert.equal(hash(change),sha256);
   const outcomes=receipt.reports.map(peer=>peer[i][1]);
   if(seen.has(sha256)){
    assert.deepEqual(outcomes,seen.get(sha256));
    continue;
   }
   seen.set(sha256,outcomes);
   for(const [side,modules] of start.profiles.entries()){
    const base=modeledBaseline(modules);
    const run=async undo=>{
     ctx.result=null;
     await ctx.onmessage({data:{mode:undo===undefined?1:9,base,change,network:'',strict:true,
      target:undo===undefined?version:version+'\n'+undo}});
     const r=ctx.result;
     assert.ok(r&&!r.error);
     assert.equal(r.change_report.sha256.proposal,sha256);
     assert.equal(r.change_report.sha256.baseline,hash(base));
     assert.equal(r.native_verified,false);
     return r;
    };
    const tx=await run();
    const accepted=outcomes[side]==='ACCEPTED';
    assert.ok(['PASS','FAIL','REVIEW'].includes(tx.status));
    assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
    let script=null,auditInverse=null,replay='NONE',omissions=0,wrong=0;
    if(tx.status==='PASS'){
     for(const peer of receipt.reports)assert.deepEqual(peer[i],[0,'ACCEPTED']);
     assert.ok(await boundMergeRecovery(tx,base,change));
     replay='STRICT';
     script=tx.generated_rollback.script;
     assert.ok(script);
    }else if(tx.status==='REVIEW'){
     assert.ok(accepted||outcomes[side].endsWith('_WARNING'));
     if(accepted)script=await structuralCandidate({base,change,modules,tx});
     if(script)replay='STRUCTURAL_ONLY';
     else if(!accepted||part==='accessprobe'){
      const result=accepted?await accessProbeControls(i,modules,tx,run):await warningControls(part,i,modules,tx,run);
      replay=accepted?'PROBE_STRUCTURAL_ONLY':'WARNING_STRUCTURAL_ONLY';
      auditInverse=result.inverse;
      omissions=result.omissions;
      wrong=result.wrong;
      const group=accepted?stats.probes:stats.warnings;
      group.scripts++;
      group.omissions+=omissions;
      group.wrong+=wrong;
     }else stats.heldWithoutScript++;
    }else{
     assert.ok(outcomes[side].endsWith('_REJECTED'));
     stats.refused++;
    }
    if(script){
     try{
      ({omissions,wrong}=await inverseControls(tx,script,run));
     }catch(error){
      throw new Error('Inverse control failed in '+part+' #'+i+' on '+modules,{cause:error});
     }
     const group=tx.status==='PASS'?stats.strict:stats.structural;
     group.scripts++;
     group.omissions+=omissions;
     group.wrong+=wrong;
    }
    rows.push([part,i,sha256,modules,hash(base),outcomes[side],tx.status,tx.change_report.decision,
     [...new Set(tx.findings.map(f=>f.code))].join(' | '),replay,script?hash(script):auditInverse??'',omissions,wrong,start.receiptPins[part]]);
   }
  }
 }
 assert.deepEqual([seen.size,rows.length],[8880,17760]);
 assert.deepEqual(stats.warnings,{scripts:52,omissions:346,wrong:52});
 assert.deepEqual(stats.probes,{scripts:36,omissions:385,wrong:36});
 const encode=row=>row.map(v=>{
  assert.match(String(v),/^[a-zA-Z0-9_, |]*$/);
  return '"'+v+'"';
 }).join(',');
 const csv=[headers,...rows].map(encode).join('\n')+'\n';
 if(csvPath)writeFileSync(csvPath,csv,{flag:'wx',mode:0o600});
 return {...stats,inputs:seen.size,checks:rows.length,digest:hash(csv),freshDeviceChecks:0,deploymentEnabled:false};
}
if(import.meta.main){
 if(process.argv.length>4||process.argv.length===4&&process.argv[2]!=='--csv'||process.argv.length===3)
  throw Error('Usage: node scripts/rc91-inverse-audit.mjs [--csv output.csv]');
 console.log(JSON.stringify(await inverseAudit(process.argv[3]),null,2));
}
