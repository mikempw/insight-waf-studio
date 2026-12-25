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
 async function inspect(data){
  ctx.tx=null;
  await ctx.onmessage({data});
  const tx=structuredClone(ctx.tx);
  assert.ok(!tx.error&&tx.native_verified===false);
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
   assert.equal(hash(binary),'12de1a8a29d16c950659cd08976ebc25f32bbde9820c81762a47652f84263346');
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
  // The full audit includes only outstanding reviews. Subset audits
  // (including later matrix additions) have independent reference counts.
  if(native&&selected===parts)assert.equal(comparisons,4645);
  return {total,counts,expanded,structural,alternatives,pairedCorrections,comparisons,deploymentEnabled:false};
 }finally{if(dir)rmSync(dir,{recursive:true,force:true})}
}
if(import.meta.main)console.log(JSON.stringify(await rehearsalAudit(process.argv.includes('--native')),null,2));
