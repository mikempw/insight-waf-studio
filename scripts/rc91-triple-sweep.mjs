// Synthetic, local-only sweep of independent three-family declarations.
// No appliance result or deployment/recovery eligibility is inferred here.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {familyCases,plan} from '../test/rc91-triple-coverage.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {acceptedUndo} from './rc91-review-baseline.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import matrix from '../public/rc91-matrix-data.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const worker='a9a3ff3c1f8f13908458ae2a871193efa81e9bb3c09b5f1d853d00369e8442e6';
export async function sweepCases(){
 assert.equal(arguments.length,0);
 await prepareFull();
 const catalog=Array.from({length:7},(_,part)=>selectCases('rc88-full-asm-'+part)).flat();
 return familyCases(catalog);
}

function load(name,pin){
 const text=readFileSync(new URL('../public/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(text),pin);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(text,ctx);
 return async data=>{
  ctx.result=undefined;
  await ctx.onmessage({data});
  assert.notEqual(ctx.result,undefined);
  return structuredClone(ctx.result);
 };
}

function nativeResults(inputs){
 const binary=join(process.env.CARGO_TARGET_DIR??'offline/validation/target','release/studio-validation');
 const p=spawnSync(binary,[],{env:{},input:inputs.map(v=>JSON.stringify(v)).join('\n')+'\n',
  encoding:'utf8',maxBuffer:8*1024*1024,timeout:90000});
 assert.ok(!p.error&&!p.signal&&p.status===0,'Build studio-validation --release first and set CARGO_TARGET_DIR if needed');
 const rows=p.stdout.trimEnd().split('\n').map(line=>JSON.parse(line));
 assert.equal(rows.length,inputs.length);
 return rows;
}

// The LTM and missing-iRule examples both define the same virtual. A null
// prediction is valid only with the independent strict parser's exact error.
export function duplicateBlocked(row,tx,forecast){
 const headers=row.change.split('\n').flatMap((line,i)=>line.startsWith('ltm virtual /Common/rc91_web { ')?[i+1]:[]);
 const f=tx?.findings?.[0];
 return row.duplicate===true&&row.fault==='irules'&&headers.length===2&&forecast===null&&
  tx?.status==='ERROR'&&tx.mode==='offline'&&tx.native_verified===false&&tx.finding_count===1&&
  tx.findings?.length===1&&tx.changes?.length===0&&tx.affected?.length===0&&
  tx.rollback_gate===undefined&&tx.change_report===undefined&&f.level==='ERROR'&&f.code==='INPUT'&&
  f.line===headers[1]&&f.source==='candidate'&&f.message==='Repeated object header in one file. Consolidate the definitions.';
}

export async function tripleSweep(native=false){
 assert.ok(arguments.length<=1&&typeof native==='boolean');
 const rows=await sweepCases();
 const strict=load('offline-worker.js',matrix.activeStrictWorker),predict=load('rc88-native-worker.js',worker);
 const profiles=[],summary=[],beforeAsm=[],asmResults=new Map(),legacy=[],beforeCategory=[],beforeFilter=[];
 // Recheck the previous synthetic digest separately. Only undo the exact
 // transitions pinned by proposal and profile. Never score this projection.
 const transitions=new Map(Object.values(acceptedUndo).flatMap(entries=>
  Object.values(entries).map(([proposal,,mask])=>[proposal,mask])));
 // The historical local sweep orders group before partition. Its distinct
 // bytes have no appliance receipt. Only project its old synthetic verdict.
 const local='61698ac72b3eae5fcadc25ab8c6fed590a6639cfce2d8650b514d6e6688f0a03';
 const reordered=rows.find(r=>r.sha256===local);
 assert.equal(reordered.group,'net+cm+auth');
 assert.ok(!transitions.has(local));
 let comparisons=0;
 for(const modules of ['asm,ltm','apm,ltm']){
  const base=modeledBaseline(modules),baseline=hash(base);
  const inputs=rows.map(({change})=>({base,change,target:matrix.version}));
  const cli=native?nativeResults(inputs):null;
  const counts={modules,references:0,advisory:0,strictPass:0,passWithRiskBlock:0,
   adverse:0,rejectionRisk:0,strictFail:0,duplicateBlocked:0};
  for(const [i,row] of rows.entries()){
   const forecast=await predict(inputs[i]);
   const tx=await strict({...inputs[i],mode:1,strict:true,network:''});
   if(cli){
    assert.deepEqual(cli[i],forecast,'Native/WASM mismatch '+modules+' '+row.label);
    comparisons++;
   }
   if(row.fault)counts.adverse++;
   else counts.references++;
   if(row.duplicate){
    assert.ok(duplicateBlocked(row,tx,forecast),row.label);
    counts.duplicateBlocked++;
    summary.push([modules,row.sha256,'INPUT_DUPLICATE']);
    beforeAsm.push(summary.at(-1));
    legacy.push(summary.at(-1));
    beforeCategory.push(summary.at(-1));
    beforeFilter.push(summary.at(-1));
    continue;
   }
   assert.ok(forecast,row.label);
   assert.deepEqual([forecast.proposal,forecast.baseline,forecast.strict,forecast.findings],
    [row.sha256,baseline,tx.status,tx.findings.map(f=>f.code)]);
   assert.deepEqual([tx.mode,tx.strict,tx.target_version,tx.native_verified,tx.forward_status,
    tx.change_report.sha256.proposal,tx.change_report.sha256.baseline,tx.rollback_gate.required,
    tx.rollback_gate.verified,forecast.nativeVerified,forecast.eligible,forecast.deploymentEnabled],
    ['merge',true,matrix.version,false,tx.status,row.sha256,baseline,true,tx.status==='PASS',false,false,false]);
   const {prediction,code}=forecast.result;
   if(tx.status!=='FAIL')assert.equal(bindForward(tx,forecast)?.prediction,prediction,row.label);
   if(row.fault){
    assert.equal(prediction,'REJECTION_RISK',row.label);
    assert.ok(['FAIL','REVIEW'].includes(tx.status)&&tx.change_report.decision==='BLOCK');
    counts.rejectionRisk++;
    if(tx.status==='FAIL')counts.strictFail++;
   }else if(tx.status==='PASS'){
    assert.equal(prediction,'MODELED_PASS',row.label);
    assert.ok(await boundMergeRecovery(tx,base,row.change),row.label);
    counts.strictPass++;
    if(tx.change_report.decision==='BLOCK')counts.passWithRiskBlock++;
   }else{
    assert.deepEqual([tx.status,tx.change_report.decision,prediction],['REVIEW','BLOCK','ACCEPTANCE_POSSIBLE'],row.label);
    counts.advisory++;
   }
   summary.push([modules,row.sha256,tx.status,tx.change_report.decision,prediction,code]);
   // In the earlier model a detached policy received the same risk
   // decision on both inventories. Preserve that digest independently.
   const unavailable=modules==='apm,ltm'&&tx.status==='PASS'&&/^asm policy /m.test(row.change);
   const hazards=tx.change_report.factors.filter(f=>f.code==='ASM_PROVISIONING');
   assert.equal(hazards.length,unavailable?1:0,row.label);
   if(modules==='asm,ltm')asmResults.set(row.sha256,summary.at(-1));
   if(unavailable){
    assert.equal(tx.change_report.decision,'BLOCK',row.label);
    assert.equal(hazards[0].points,80,row.label);
    const prior=asmResults.get(row.sha256);
    assert.equal(prior[2],'PASS',row.label);
    beforeAsm.push([modules,row.sha256,tx.status,prior[3],prediction,code]);
   }else beforeAsm.push(summary.at(-1));
   const promoted=transitions.get(row.sha256)&(modules==='asm,ltm'?1:2);
   if(promoted)assert.ok(!row.fault&&tx.status==='PASS');
   legacy.push(promoted||row.sha256===local?
    [modules,row.sha256,'REVIEW','BLOCK','ACCEPTANCE_POSSIBLE','INDEPENDENT_TRIPLE']:beforeAsm.at(-1));
   // APM URL filters and categories were qualified separately. A triple
   // with both first gained a modeled inverse with the filter change.
   const category=promoted&&modules==='apm,ltm'&&/^sys url-db url-category /m.test(row.change);
   const filter=promoted&&modules==='apm,ltm'&&/^apm url-filter /m.test(row.change);
   for(const [present,code] of [[category,'URL_CATEGORY_UNTESTED'],[filter,'URL_FILTER_UNTESTED']]){
    if(!present)continue;
    assert.equal(tx.change_report.decision,'BLOCK',row.label);
    assert.deepEqual(tx.change_report.factors.filter(f=>f.code===code).map(f=>f.points),[80],row.label);
   }
   beforeFilter.push(filter?legacy.at(-1):beforeAsm.at(-1));
   beforeCategory.push(category?legacy.at(-1):beforeFilter.at(-1));
  }
  profiles.push(counts);
 }
 assert.equal(hash(JSON.stringify(beforeAsm)),'5f09c20be32d251f46fb2a9cc85bbc0d9879885eb252fdbeaa4164738312f136');
 assert.equal(hash(JSON.stringify(legacy)),'19fd4b1e8c4ce2f0156c9cbdb7b0e244b399668c3ee9d7fd7ccaf22fe89cb263');
 assert.equal(hash(JSON.stringify(beforeCategory)),'58ba8468b43ca911889ad514004b47145eb84df528eb69369c8e10cc36a1b766');
 assert.equal(hash(JSON.stringify(beforeFilter)),'34ca043b1461f5a65c81e96cbc72218c44afdc6d0da9edb34e3389322ea90f1a');
 return {source:'SYNTHETIC_OFFLINE',version:matrix.version,build:matrix.build,worker,
  strictWorker:matrix.activeStrictWorker,plan,digest:hash(JSON.stringify(summary)),profiles,
  total:summary.length,nativeComparisons:comparisons,deviceObservations:0,blocked:true,
  nativeVerified:false,eligible:false,rollbackVerified:false,deploymentEnabled:false};
}

if(import.meta.main){
 const args=process.argv.slice(2);
 assert.ok(!args.length||(args.length===1&&args[0]==='--native'));
 console.log(JSON.stringify(await tripleSweep(args.length===1),null,2));
}
