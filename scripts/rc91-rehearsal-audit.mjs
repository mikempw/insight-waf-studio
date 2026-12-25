// Rehearse the UI against every exact, accepted matrix REVIEW. An optional
// Linux CLI run compares the complete native and WebAssembly reports.
import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {parts,profiles} from './rc91-matrix.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
const hash=data=>createHash('sha256').update(data).digest('hex');
const {version,build}=matrix;

export async function rehearsalAudit(native=false,selected=parts){
 await prepareFull();
 const source=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 assert.equal(hash(source),matrix.activeStrictWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(source,ctx);
 const dir=native?mkdtempSync(join(tmpdir(),'studio-rc91-')):null;
 let comparisons=0;
 // Count actual reports in both modes so an omitted control cannot
 // be masked by more forward checks of unrelated examples.
 const calls={forward:{},manual:{}};

 async function inspect(data){
  ctx.tx=null;
  await ctx.onmessage({data});
  const tx=structuredClone(ctx.tx);
  assert.ok(!tx.error&&tx.native_verified===false);
  assert.ok(data.mode===1||data.mode===9);
  const counts=data.mode===1?calls.forward:calls.manual;
  counts[tx.status]=(counts[tx.status]??0)+1;
  if(dir){
   const {base,change,target}=data,undo=target.slice(version.length+1);
   assert.equal(data.mode,undo?9:1);
   assert.equal(target,version+(undo?'\n'+undo:''));
   for(const [file,value] of Object.entries({base,change,undo}))
    writeFileSync(join(dir,file),value,{mode:0o600});
   const args=['merge','base','change',...(undo?['--rollback','undo']:[]),'--strict','--target',version];
   const p=spawnSync(join(dir,'verify'),args,{cwd:dir,env:{},encoding:'utf8',timeout:10000,maxBuffer:4194304});
   assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
   assert.ok(isDeepStrictEqual(JSON.parse(p.stdout),tx),'Native and WASM divergence on '+hash(change));
   comparisons++;
  }
  return tx;
 }
 const counts={},expanded={};
 let total=0,structural=0,alternatives=0,pairedCorrections=0;
 try{
  if(dir){
   const binary=readFileSync('offline/bin/linux-x86_64/bigip-offline');
   assert.equal(hash(binary),'a3a0b7f0e2181ded26585790f95d8be62d528611a191820f942f6e0d8cc8378f');
   writeFileSync(join(dir,'verify'),binary,{mode:0o500,flag:'wx'});
  }
  for(const part of selected)for(const row of selectCases('rc88-full-asm-'+part))for(const modules of profiles){
   const change=row.text,base=modeledBaseline(modules);
   const ref=matrixLookup({version,build,modules,proposalSha256:hash(change),baselineSha256:hash(base)});
   assert.ok(ref);
   if(ref.native!=='ACCEPTED'||ref.strict!=='REVIEW')continue;
   const proof=await acceptedReview({base,change,modules,version,build,keepSettingProfile:true},inspect);
   assert.ok(proof,'No rehearsal for '+[part,row.index,modules].join('/'));
   assert.ok(proof.blocked&&!proof.eligible&&!proof.deploymentEnabled&&!proof.nativeVerified&&!proof.rollbackVerified);
   counts[proof.kind]=(counts[proof.kind]??0)+1;
   if(!Number.isInteger(part))expanded[proof.kind]=(expanded[proof.kind]??0)+1;
   total++;
   if(proof.structuralMatch)structural++;
   const alt=proof.alternative;
   if(proof.kind==='CURRENT_SETTING')assert.equal(alt.modules,modules);
   if(!alt)continue;
   assert.ok(alt.base!==base||alt.change!==change);
   assert.ok(alt.strict&&alt.negativeControlRejected&&alt.undo&&alt.blocked&&!alt.eligible&&!alt.deploymentEnabled&&!alt.rollbackVerified);
   assert.equal(alt.baselineSha256,hash(alt.base));
   assert.equal(alt.proposalSha256,hash(alt.change));
   alternatives++;
   if(alt.recordedAlternativeAt)pairedCorrections++;
  }
  if(selected===parts){
   // The 14 original groups contain 832 held checks. Two credential
   // templates never enter the engine. Of 79 additional modeled baselines,
   // 63 remain on review and 16 pass removal but retain a service block.
   assert.equal(total,832);
   assert.deepEqual(calls.forward,{REVIEW:830+63,PASS:703+16});
   // One failed control for every structural or strict restoration.
   assert.deepEqual(calls.manual,{REVIEW:788,PASS:703,FAIL:788+703});
  }
  if(native){
   const reports=Object.values(calls).flatMap(group=>Object.values(group));
   assert.equal(comparisons,reports.reduce((sum,n)=>sum+n,0));
  }
  return {total,counts,expanded,structural,alternatives,pairedCorrections,comparisons,deploymentEnabled:false};
 }finally{if(dir)rmSync(dir,{recursive:true,force:true})}
}
if(import.meta.main)console.log(JSON.stringify(await rehearsalAudit(process.argv.includes('--native')),null,2));
