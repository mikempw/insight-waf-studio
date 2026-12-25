// Reconcile each generated service alternative, including interruption after
// every complete object. Cache repeated identical model runs by all inputs.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {generateServiceFix,serviceFixes} from '../public/rc88-service-fixes.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {lookupMcpd} from '../public/rc88-mcpd-index.mjs';
import {cases86} from '../test/rc86-cases.mjs';
import {serviceRisk} from '../public/rc88-recovery-review.mjs';
import {expectedReviews} from '../test/rc88-review-trial.mjs';
import paired from '../test/rc88-ve-forecast.json' with {type:'json'};
import {projectReviews88} from './rc88-evidence.mjs';
import {restoredBytes} from './rc88-review-inverse.mjs';
import {decision} from './rc88-ve-parity.mjs';
import snapshot from '../public/qualification-data.mjs';
const currentWorker='b9510c4754da1e7abb14d5af53750da4dfc4f0637e85688d5e42ef5cc9a43bf1';

const hash=s=>createHash('sha256').update(s).digest('hex');
const version='17.5.1.6',build='0.0.25';
const renamed={prefix:'Shop-09',first:'203.0.113.81',second:'203.0.113.82',vip:'203.0.113.91'};
const supportsCli=process.platform==='linux'&&process.arch==='x64';
function verifier(path){
 const worker=readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(worker),currentWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(worker,ctx);
 if(path){
  const bytes=readFileSync(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url));
  assert.equal(hash(bytes),'d1c39f4ac3470e37537b10df2f56942324f53a01887f04ed64648041fd34bc47');
  writeFileSync(join(path,'verify'),bytes,{mode:0o500,flag:'wx'});
 }
 const cache=new Map();
 return async(base,change,undo='')=>{
  const key=JSON.stringify([base,change,undo]);
  if(cache.has(key))return cache.get(key);
  ctx.result=null;
  await ctx.onmessage({data:{base,change,mode:undo?9:1,strict:true,network:'',target:undo?version+'\n'+undo:version}});
  const tx=structuredClone(ctx.result);
  if(path){
   for(const [file,value] of Object.entries({base,change,undo}))writeFileSync(join(path,file),value,{mode:0o600});
   const args=['merge','base','change',...(undo?['--rollback','undo']:[]),'--strict','--target',version];
   const run=spawnSync(join(path,'verify'),args,{cwd:path,env:{},encoding:'utf8',timeout:10000,maxBuffer:4194304});
   assert.ok(!run.error&&!run.signal);
   const native=JSON.parse(run.stdout);
   assert.equal(run.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
   assert.deepEqual(decision(native),decision(tx));
   assert.deepEqual(native.manual_rollback,tx.manual_rollback);
  }
  const digests=tx.change_report.sha256;
  assert.deepEqual([digests.baseline,digests.proposal],[hash(base),hash(change)]);
  if(undo)assert.equal(digests.rollback,hash(undo));
  cache.set(key,tx);
  return tx;
 };
}

async function audit(verify){
 const inputs=cases86(),reports=expectedReviews();
 const {batches,suites,recordedAt,...record}=paired;
 assert.deepEqual(projectReviews88({...record,reports},record.finished),paired);
 const results=[];
 function confirm(text,base,modules,expected){
  const proposalSha256=hash(text);
  const ref=lookupMcpd({version,build,modules,proposalSha256,baselineSha256:hash(base)});
  assert.ok(ref.exact&&ref.native==='ACCEPTED'&&ref.strict===expected);
  const i=inputs.findIndex(row=>row.text===text);
  const receipt=reports[0].rows[i];
  assert.deepEqual([receipt.sha256,receipt.status,receipt.exit],[proposalSha256,'ACCEPTED',0]);
  return snapshot.rows[ref.rowIndex];
 }
 for(const {index,modules,task} of serviceFixes){
  const base=modeledBaseline(modules);
  const {original,corrected}=generateServiceFix(index);
  assert.equal(original,inputs[index].text);
  const held=confirm(original,base,modules,'REVIEW');
  assert.equal(held.reviewAction,'alternative');
  const alt=confirm(corrected,base,modules,'PASS');
  assert.equal(held.correction.reference,alt.sources[0][1]);
  assert.equal(original.replace(held.correction.before,()=>held.correction.after),corrected);
  const counts=[],risk=serviceRisk(held.findings,modules);
  for(const custom of [undefined,renamed]){
   const draft=generateServiceFix(index,custom);
   const before=await verify(base,draft.original);
   assert.equal(before.native_verified,false);
   assert.equal(before.change_report.decision,'BLOCK');
   if(risk){
    // The archived REVIEW remains intact. The current engine can remove
    // these new objects, but their traffic settings still need correction.
    assert.equal(before.status,'PASS');
    assert.deepEqual(before.change_report.factors.map(f=>[f.code,f.points]),[[risk,80],['UNTESTED',10]]);
    assert.ok(await boundMergeRecovery(before,base,draft.original));
    const undo=before.generated_rollback.script;
    const supplied=await verify(base,draft.original,undo);
    assert.equal(supplied.status,'PASS');
    assert.equal(supplied.change_report.decision,'BLOCK');
    assert.ok(supplied.rollback_gate.verified&&supplied.manual_rollback.matches_baseline);
    assert.deepEqual(restoredBytes(base,draft.original,undo.trimEnd(),supplied),Buffer.from(base));
    const lines=undo.trimEnd().split('\n');
    for(let i=0;i<lines.length;i++){
     const incomplete=await verify(base,draft.original,lines.toSpliced(i,1).join('\n'));
     assert.equal(incomplete.rollback_gate.verified,false);
     assert.notEqual(incomplete.status,'PASS');
    }
   }else{
    assert.equal(task,'asm/Policy attachment');
    assert.equal(before.status,'REVIEW');
    assert.equal(before.rollback_gate.verified,false);
   }
   const objects=draft.corrected.split(/(?=^[a-z])/gm);
   assert.ok(objects.length>1);
   for(let n=1;n<=objects.length;n++){
    const change=objects.slice(0,n).join('');
    const tx=await verify(base,change);
    assert.equal(tx.status,'PASS');
    assert.equal(tx.native_verified,false);
    assert.ok(await boundMergeRecovery(tx,base,change));
    const undo=tx.generated_rollback.script;
    assert.equal(tx.generated_rollback.command_count,n);
    if(n===objects.length){
     assert.equal(tx.change_report.decision,'REVIEW');
     if(!custom)assert.equal(undo,held.correction.undo);
    }
    const supplied=await verify(base,change,undo);
    assert.equal(supplied.status,'PASS');
    assert.ok(supplied.rollback_gate.verified&&supplied.manual_rollback.matches_baseline);
    assert.deepEqual(restoredBytes(base,change,undo.trimEnd(),supplied),Buffer.from(base));
    const wrong=n===1?undo.trimEnd()+'_wrong\n':undo.trimEnd().split('\n').slice(0,-1).join('\n')+'\n';
    const bad=await verify(base,change,wrong);
    assert.equal(bad.rollback_gate.verified,false);
    assert.notEqual(bad.status,'PASS');
   }
   counts.push(objects.length);
  }
  assert.equal(counts[0],counts[1]);
  results.push({index,task,modules,original:hash(original),correction:hash(corrected),operationalRisk:risk,
   sameProfileRepeat:modules===reports[0].provisioned.join(','),prefixes:counts[0]});
 }
 return {status:'HOLD',version,build,scope:'VE',worker:currentWorker,cliCompared:supportsCli,
  historicalPairs:results.length,distinctAlternatives:new Set(results.map(r=>r.correction)).size,
  sameProfileRepeat:results.filter(r=>r.sameProfileRepeat).length,
  correctedPrefixes:results.reduce((n,r)=>n+r.prefixes,0),customizedPrefixes:results.reduce((n,r)=>n+r.prefixes,0),
  freshDeviceEvidence:false,originalRollbackVerified:false,liveRestorationVerified:false,serviceVerified:false,
  deploymentEnabled:false,results};
}

export async function serviceFixAudit(){
 const tmp=supportsCli?mkdtempSync(join(tmpdir(),'studio-service-fixes-')):null;
 try{return await audit(verifier(tmp))}
 finally{if(tmp)rmSync(tmp,{recursive:true,force:true})}
}
if(import.meta.main)console.log(JSON.stringify(await serviceFixAudit(),null,2));
