// Linux x86_64, Node 24. Both targets compile the same Rust model. The
// independent byte check below handles these exact create/delete fixtures
// only. It does not serialize MCPD or recover a real running configuration.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {refresh,replayBase} from '../test/rc30-coverage.mjs';
import {asmMatrix} from '../test/rc30-asm-services.mjs';
import {teardown} from '../test/qualification-recovery.mjs';
import {singletons} from '../test/rc46-platform.mjs';
import {reviewReplay} from './rc88-review-replay.mjs';
import {checkAccepted} from './rc91-review-baseline.mjs';
import {decision} from './rc88-ve-parity.mjs';
import {serviceRisk,serviceBlocked} from '../public/rc88-recovery-review.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const original=readFileSync(new URL('../test/rc30-asm-services.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const originalDigest='6915d3818178d9a80a29ee967a40af1dd0a99cdb17e5e46272af2adb09e01dbc';
const originalInventory='asm,gtm,ltm';
const historicalIndices=[31,32,33,34,36,37,38,39,41,42,43,44,46,47,48,49];
const generatedDigest='b99cc509bc5a5feb210fb16c5cd1202d71a1fa67206882912693ecad4ba413f9';

// These 16 services have a different inventory from both RC.91 profiles.
// Bind the original verify-merge observation and modeled inventory separately.
export function historicalWaf(row){
 const index=historicalIndices[row.case-32];
 if(index===undefined){
  assert.notEqual(row.modules,originalInventory);
  return null;
 }
 assert.equal(hash(original),originalDigest);
 const {rows,...meta}=JSON.parse(original);
 assert.deepEqual(meta,{result:'OBSERVED',proposalVerified:false,unchanged:true,version:'17.5.1.6',
  build:'0.0.25',mode:'verify-merge',provisioned:['asm','gtm','ltm']});
 assert.equal(rows.length,50);
 const {module,text}=asmMatrix[index],sha256=hash(text);
 assert.deepEqual(rows[index],{module,index,sha256,exit:0,status:'ACCEPTED',codes:[]});
 const modules=meta.provisioned.join(','),base=replayBase([meta.version,meta.build,modules,sha256].join('/'));
 assert.equal(hash(base),'9dbb089b44713b9c1d3b06d2127ee5d7a1ccb8b405d4448aaee69bd452ef3179');
 assert.deepEqual([row.template,row.modules,row.baseline,row.proposal,row.inverse],
  [false,modules,hash(base),sha256,hash(teardown(text))]);
 return {source:'rc30-asm-services #'+index,receiptSha256:originalDigest,
  version:meta.version,build:meta.build,modules,proposalSha256:sha256,
  mode:meta.mode,unchanged:true,accepted:true,proposalVerified:false};
}
const currentWorker='6e15c701e85b36f908940c0b0af892af044382934c10f581d4e88d649c7fa4ca';
const engine='469f8610f8bcf367864c5d522b7e063fe7e64a4c23263c3cef58e05faf022e02';

// Preserve every byte of each top-level stanza, including multiline rules.
// Reject unrecognized shapes, aliases, duplicates and unexpected operations.
function split(text){
 assert.ok(text.endsWith('\n')&&!text.includes('\r'));
 const objects=new Map();
 for(const stanza of text.split(/(?=^[a-z])/gm)){
  const key=/^([a-z][a-z0-9 -]*(?: \/Common\/[A-Za-z0-9_.-]+)?) \{/.exec(stanza)?.[1];
  assert.ok(key&&stanza.endsWith('}\n')&&!objects.has(key));
  objects.set(key,stanza);
 }
 assert.equal([...objects.values()].join(''),text);
 return objects;
}
export function restoredBytes(base,change,undo,report){
 const state=split(base),objects=split(change);
 const created=report.changes;
 assert.deepEqual(created.map(c=>c.object).sort(),[...objects.keys()].sort());
 for(const c of created){
  assert.ok(c.action==='create'&&!state.has(c.object));
  state.set(c.object,objects.get(c.object));
 }
 const steps=report.manual_rollback.steps;
 assert.equal(steps.map(s=>s.action+' '+s.object).join('\n'),undo);
 for(const [i,s] of steps.entries()){
  assert.deepEqual([s.action,s.status,s.step,s.line],['delete','STAGED',i+1,i+1]);
  assert.ok(state.delete(s.object));
 }
 return Buffer.from([...state.values()].join(''));
}

function targets(root,worker){
 const bytes=readFileSync(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url));
 const source=readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(bytes),engine);
 assert.equal(hash(source),worker);
 const bin=join(root,'bigip-offline');
 writeFileSync(bin,bytes,{flag:'wx',mode:0o500});
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(source,ctx);
 return async function compare(base,change,undo,version,risk=null,originalWaf=false){
  const supplied=undo!==null;
  for(const [name,text] of Object.entries(supplied?{base,change,undo}:{base,change}))writeFileSync(join(root,name),text,{mode:0o600});
  const p=spawnSync(bin,['merge','base','change',...(supplied?['--rollback','undo']:[]),'--strict','--target',version],
   {cwd:root,encoding:'utf8',timeout:10000,maxBuffer:4194304});
  assert.ok(!p.error&&!p.signal&&(risk?[0,1]:[1,2]).includes(p.status));
  const cli=JSON.parse(p.stdout);
  ctx.result=null;
  await ctx.onmessage({data:{strict:true,mode:supplied?9:1,base,change,network:'',target:supplied?version+'\n'+undo:version}});
  const wasm=structuredClone(ctx.result);
  assert.deepEqual(decision(cli),decision(wasm));
  assert.deepEqual(cli.manual_rollback,wasm.manual_rollback);
  assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[cli.status]);
  for(const r of [cli,wasm]){
   assert.deepEqual([r.forward_status,r.rollback_gate.source,r.rollback_gate.verified,r.change_report.decision],
    [risk?'PASS':'REVIEW',supplied?'supplied':'generated',!!risk&&r.status==='PASS','BLOCK']);
   if(risk){
    assert.ok(serviceBlocked(r,risk));
    if(r.status==='PASS'){
     if(originalWaf){
      assert.equal(risk,'ASM_ASSOCIATION');
      assert.equal(r.generated_rollback.command_count,6);
      assert.equal(hash(r.generated_rollback.script),generatedDigest);
      assert.deepEqual([r.generated_rollback.status,r.native_verified,r.target_version,r.strict],
       ['PASS',false,version,true]);
     }else if(risk==='ASM_ASSOCIATION'||risk==='ASM_DISABLED'){
      // The archived teardown keeps the pool until after the iRule and
      // policy. The current generator removes it once the listener is gone.
      // Pin the generated order separately and retain the supplied script
      // unchanged for the historical byte reconstruction and all omissions.
      checkAccepted(3,risk==='ASM_ASSOCIATION'?142:181,0,r);
      const steps=undo.split('\n');
      assert.equal(steps.length,7);
      assert.match(steps[4],/^delete ltm pool /);
      steps.splice(2,0,steps.splice(4,1)[0]);
      assert.equal(r.generated_rollback.script,steps.join('\n')+'\n');
     }else assert.equal(r.generated_rollback.script,undo+'\n');
     assert.equal(r.generated_rollback.native_verified,false);
     assert.equal(r.generated_rollback.matches_baseline,true);
     assert.deepEqual(r.findings,[]);
     if(supplied)assert.equal(r.manual_rollback.coverage.gap_count,0);
     else assert.equal(r.manual_rollback.status,'NOT_REQUESTED');
    }
   }
   const sums=r.change_report.sha256;
   assert.deepEqual([sums.baseline,sums.proposal,sums.rollback],[hash(base),hash(change),hash(undo??r.generated_rollback.script)]);
  }
  return [cli,wasm];
 };
}

export async function inverseAudit(){
 const review=await reviewReplay(),inputs=new Map(),db=new DatabaseSync(':memory:');
 try{await refresh(db,undefined,(id,text)=>inputs.set(id,text))}finally{db.close()}
 const root=mkdtempSync(join(tmpdir(),'studio-review-inverse-'));
 try{
  const compare=targets(root,currentWorker);
  const cases=[];
  for(const row of review.cases){
   const id=[row.version,row.build,row.modules,row.proposalSha256].join('/');
   const base=replayBase(id),change=inputs.get(id);
   assert.equal(hash(base),row.baselineSha256);
   assert.equal(hash(change),row.proposalSha256);
   const undo=teardown(change);
   const result={case:row.case,modules:row.modules,template:row.template,
    baseline:row.baselineSha256,proposal:row.proposalSha256,rollbackVerified:false};
   if(!undo){
    assert.equal(row.structuralInverseSha256,null);
    // The exact historical command presupposes original settings that the
    // replay baseline does not contain. Do not supply invented prior state.
    const command=singletons.get(change.trim())[3]+'\n';
    for(const r of await compare(base,change,command,row.version)){
     assert.equal(r.status,'FAIL');
     assert.equal(r.manual_rollback.matches_baseline,false);
     assert.ok(r.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
    }
    cases.push({...result,inverse:hash(command),outcome:'MISSING_PRIOR',omissions:0});
    continue;
   }
   assert.equal(hash(undo),row.structuralInverseSha256);
   const risk=serviceRisk(row.findings,row.modules);
   const observation=historicalWaf({...result,inverse:hash(undo)});
   if(observation){
    assert.deepEqual([row.version,row.build,row.historical,row.references,risk],
     [observation.version,observation.build,'ACCEPTED',[observation.source],'ASM_ASSOCIATION']);
    // Generate without any supplied commands. Re-submit the independent
    // generated order as well as the different historical teardown below.
    const generated=await compare(base,change,null,row.version,risk,true);
    for(const r of generated)assert.equal(r.status,'PASS');
    const generatedUndo=generated[0].generated_rollback.script;
    assert.notEqual(generatedUndo,undo+'\n');
    for(const r of await compare(base,change,generatedUndo,row.version,risk,true)){
     assert.equal(r.status,'PASS');
     assert.equal(r.manual_rollback.matches_baseline,true);
     assert.deepEqual(r.manual_rollback.residual_objects,[]);
     // The generated script includes a final LF, unlike teardown().
     assert.ok(restoredBytes(base,change,generatedUndo.slice(0,-1),r).equals(Buffer.from(base)));
    }
   }
   for(const r of await compare(base,change,undo,row.version,risk,!!observation)){
    assert.equal(r.status,risk?'PASS':'REVIEW');
    assert.equal(r.manual_rollback.matches_baseline,true);
    assert.deepEqual(r.manual_rollback.residual_objects,[]);
    assert.ok(restoredBytes(base,change,undo,r).equals(Buffer.from(base)));
   }
   const commands=undo.split('\n');
   for(const [i,line] of commands.entries()){
    // A single missing delete would leave no command. Use a wrong target
    // instead, so both engines still exercise the supplied rollback path.
    const bad=commands.length===1?line+'_missing':commands.filter((_,j)=>j!==i).join('\n');
    for(const r of await compare(base,change,bad,row.version,risk,!!observation)){
     assert.equal(r.status,'FAIL');
     assert.equal(r.manual_rollback.matches_baseline,false);
     assert.ok(r.manual_rollback.residual_objects.includes(line.slice(7)));
     assert.ok(r.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
    }
   }
   cases.push({...result,inverse:hash(undo),outcome:risk?'MODELED_INVERSE':'STRUCTURAL_ONLY',
    ...(observation?{observation,generatedInverse:generatedDigest}:{}),
    historicalStrict:row.strict,currentStrict:risk?'PASS':'REVIEW',decision:'BLOCK',risk,
    omissions:commands.length===1?0:commands.length,wrongTarget:commands.length===1});
  }
  return {engine,worker:currentWorker,historicalWorker:review.worker,version:review.version,build:review.build,status:'HOLD',
   deploymentEnabled:false,rollbackVerified:false,freshDeviceEvidence:false,
   limitations:['Both builds share the Rust model. Byte equality covers the synthetic stanza reconstruction only.',
    'No effective defaults, secrets, service state or appliance restoration were verified.'],
   structural:cases.filter(r=>r.outcome!=='MISSING_PRIOR').length,
   structuralOnly:cases.filter(r=>r.outcome==='STRUCTURAL_ONLY').length,
   modeled:cases.filter(r=>r.outcome==='MODELED_INVERSE').length,
   missingPrior:cases.filter(r=>r.outcome==='MISSING_PRIOR').length,
   omissions:cases.reduce((n,r)=>n+r.omissions,0),wrongTargets:cases.filter(r=>r.wrongTarget).length,cases};
 }finally{rmSync(root,{recursive:true,force:true})}
}
if(import.meta.main)console.log(JSON.stringify(await inverseAudit(),null,2));
