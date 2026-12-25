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
import {start,readReceipt} from './rc91-review-baseline.mjs';
import {parts,profiles} from './rc91-matrix.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
const hash=data=>createHash('sha256').update(data).digest('hex');
const {version,build}=matrix;

const inventoryParts=[
 'pairs','triples','cover1','aclmerge','sites','queries','failover','dnswaf','dnswafcustom',
 'firewall','firefix','fireports','filter',
 'access','accessfix','tlsfix','constraints','contexts','explicit','holdout','httpchains','novel',
 'persistence','repairs','snat','stacks','transport','edge','private','bindings'
];
export async function rehearsalAudit(native=false,selected=parts,output=null){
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
 const inventory=selected===inventoryParts;
 const rows=[],seen=new Set(),checked=new Set();
 if(inventory)for(const part of selected){
  const receipt=readReceipt(part),inputs=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(inputs,selectCases('rc88-full-apm-'+part));
  assert.deepEqual(receipt.profiles.map(r=>r.modules),profiles);
  assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.deploymentEnabled],[true,true,false]);
  assert.equal(receipt.inputs,hash(JSON.stringify(inputs.map(r=>hash(r.text)))));
  for(const [i,row] of inputs.entries()){
   if(receipt.reports.every(peer=>peer[i][0]===0&&peer[i][1]==='ACCEPTED'))checked.add(part+'/'+i);
  }
 }
 let total=0,structural=0,alternatives=0,pairedCorrections=0;
 try{
  if(dir){
   const binary=readFileSync('offline/bin/linux-x86_64/bigip-offline');
   assert.equal(hash(binary),'469f8610f8bcf367864c5d522b7e063fe7e64a4c23263c3cef58e05faf022e02');
   writeFileSync(join(dir,'verify'),binary,{mode:0o500,flag:'wx'});
  }
  for(const part of selected)for(const [i,row] of selectCases('rc88-full-asm-'+part).entries())for(const modules of profiles){
   const change=row.text,base=modeledBaseline(modules);
   const ref=matrixLookup({version,build,modules,proposalSha256:hash(change),baselineSha256:hash(base)});
   assert.ok(ref);
   if(ref.native!=='ACCEPTED'||ref.strict!=='REVIEW')continue;
   const proof=await acceptedReview({base,change,modules,version,build,keepSettingProfile:true},inspect);
   assert.ok(proof,'No rehearsal for '+[part,row.index,modules].join('/'));
   assert.ok(proof.blocked&&!proof.eligible&&!proof.deploymentEnabled&&!proof.nativeVerified&&!proof.rollbackVerified);
   counts[proof.kind]=(counts[proof.kind]??0)+1;
   if(!Number.isInteger(part))expanded[proof.kind]=(expanded[proof.kind]??0)+1;
   if(inventory&&proof.inventory){
    assert.ok(checked.has(part+'/'+i));
    const inv=proof.inventory;
    assert.equal(inv.proposalSha256,hash(change));
    assert.equal(inv.baselineSha256,hash(modeledBaseline(inv.modules)));
    assert.ok(inv.base!==base&&inv.blocked&&inv.modeledRestoration&&inv.negativeControlRejected);
    assert.ok(!inv.rollbackVerified&&!inv.deploymentEnabled&&!inv.nativeVerified&&!proof.alternative);
    const key=hash(change)+'/'+modules;
    if(!seen.has(key)){
     seen.add(key);
     rows.push([part,i,hash(change),start.receiptPins[part],modules.replaceAll(',','+'),ref.strict,
      inv.modules.replaceAll(',','+'),inv.baselineSha256,[inv.serviceCode,inv.secondaryCode].filter(Boolean).join("+"),inv.omissions,1,'BLOCK']);
    }
   }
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
   // The 14 original groups contain 815 held checks. Two credential
   // templates never enter the engine. Of 77 additional modeled baselines,
   // 50 remain on review and 27 pass removal but retain a service block.
   assert.equal(total,815);
   assert.deepEqual(calls.forward,{REVIEW:813+50,PASS:688+27});
   // On the 14 original groups, 14 empty backend and 13 access
   // inventories add full replay, every omission and a wrong target.
   assert.deepEqual(calls.manual,{REVIEW:771,PASS:688+27,FAIL:771+688+27+42+113});
  }
  if(native){
   const reports=Object.values(calls).flatMap(group=>Object.values(group));
   assert.equal(comparisons,reports.reduce((sum,n)=>sum+n,0));
  }
  if(inventory){
   const inputs=new Set(rows.map(row=>row[2])).size;
   const omissions=rows.reduce((total,row)=>total+row[9],0);
   assert.deepEqual([inputs,rows.length,omissions],[489,876,7788]);
   const header='group,index_zero_based,proposal_sha256,original_receipt_sha256,original_modules,original_status,synthetic_modules,synthetic_baseline_sha256,service_block,omissions_blocked,wrong_targets_blocked,deployment';
   const csv=[header,...rows.map(row=>row.join(','))].join('\n')+'\n';
   if(output)writeFileSync(output,csv,{mode:0o600,flag:'wx'});
   return {inputs,checks:rows.length,omissions,wrongTargets:rows.length,digest:hash(csv),comparisons,
    freshDeviceChecks:0,deploymentEnabled:false};
  }
  return {total,counts,expanded,structural,alternatives,pairedCorrections,comparisons,deploymentEnabled:false};
 }finally{if(dir)rmSync(dir,{recursive:true,force:true})}
}
if(import.meta.main){
 const args=process.argv.slice(2),native=args.includes('--native'),inventory=args.includes('--inventory');
 const extra=args.filter(arg=>!['--native','--inventory'].includes(arg));
 assert.ok(!extra.length||inventory&&extra.length===2&&extra[0]==='--csv'&&extra[1]);
 console.log(JSON.stringify(await rehearsalAudit(native,inventory?inventoryParts:parts,extra[1]),null,2));
}
