// Synthetic, local-only sweep of independent three-family declarations.
// No appliance result or deployment/recovery eligibility is inferred here.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {combinations} from '../test/rc91-combinations.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import matrix from '../public/rc91-matrix-data.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const plan='41c7e93be12dae02e215a6d681d010a42dd2cc9dc382fd4bbd33e278cc29882f';
const worker='cda229a77e3a646bea13654a1b275359ccce5d355dff5ba22974b6c0a4c7e63f';
const families=[
 ['ltm',1123,1085],['asm',1078],['apm',1121,1052],['afm',1106,1104],
 ['gtm',1059,1061],['sslo',1122],['cgnat',1110,1109],['pem',1113],
 ['avr',1108,1100],['irules',1090,1091],['tls',1088,1089],['net',1086,1087],
 ['sys',1096],['cm',1093,1094],['auth',1095],['dos',1115],['fps',1114],
 ['url-db',1119,1120]
];

export async function sweepCases(){
 assert.equal(arguments.length,0);
 await prepareFull();
 const catalog=Array.from({length:7},(_,part)=>selectCases('rc88-full-asm-'+part)).flat();
 const compose=ids=>ids.map(i=>catalog[i].text).join('').replaceAll('/Common/qa_','/Common/rc91_');
 const references=[],controls=[];
 const pairs=combinations(catalog,'pairs');
 function add(group,fault,ids){
  const change=compose(ids);
  assert.ok(change.length<2048&&change.endsWith('\n')&&!/['"\r\0@]|password|credential|secret|admin-dn|\b(?:vcmp|ilx)\b/i.test(change));
  const duplicate=ids.includes(1123)&&ids.includes(1091);
  const label=group+(fault?' bad='+fault:'');
  const row=Object.freeze({group,fault,duplicate,label,ids:Object.freeze(ids),change,sha256:hash(change)});
  (fault?controls:references).push(row);
 }
 for(let i=0;i<families.length;i++)for(let j=i+1;j<families.length;j++){
  const [a,first]=families[i],[b,second]=families[j];
  assert.equal(pairs.find(r=>r.module===a+'+'+b)?.text,compose([first,second]));
  for(let k=j+1;k<families.length;k++){
   const triple=[families[i],families[j],families[k]];
   const group=triple.map(([family])=>family).join('+');
   const ids=triple.map(([,id])=>id);
   add(group,null,ids);
   // Exercise every available fault independently. When none exists the
   // extra missing TLS parent is a separate control, never a fourth success.
   let applied=0;
   for(const [at,[family,,bad]] of triple.entries())if(bad){
    add(group,family,ids.with(at,bad));
    applied++;
   }
   if(!applied)add(group,'missing-tls',[...ids,1089]);
  }
 }
 const rows=[...references,...controls];
 assert.equal(hash(JSON.stringify(rows.map(r=>[r.label,r.ids,r.sha256]))),plan);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,rows.length);
 return Object.freeze(rows);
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
 const profiles=[],summary=[];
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
    counts.strictPass++;
    if(tx.change_report.decision==='BLOCK')counts.passWithRiskBlock++;
   }else{
    assert.deepEqual([tx.status,tx.change_report.decision,prediction],['REVIEW','BLOCK','ACCEPTANCE_POSSIBLE'],row.label);
    counts.advisory++;
   }
   summary.push([modules,row.sha256,tx.status,tx.change_report.decision,prediction,code]);
  }
  profiles.push(counts);
 }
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
