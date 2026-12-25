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

export async function inverseAudit(csvPath){
 await prepareFull();
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 const src=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 checkAuditIndexes(src);
 runInNewContext(src,ctx);
 const rows=[],seen=new Map();
 const controls=()=>({scripts:0,omissions:0,wrong:0});
 const stats={strict:controls(),structural:controls(),heldWithoutScript:0,refused:0};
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
    let script=null,replay='NONE',omissions=0,wrong=0;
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
     else stats.heldWithoutScript++;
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
     [...new Set(tx.findings.map(f=>f.code))].join(' | '),replay,script?hash(script):'',omissions,wrong,start.receiptPins[part]]);
   }
  }
 }
 assert.deepEqual([seen.size,rows.length],[8880,17760]);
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
