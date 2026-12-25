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
import {teardown} from '../test/qualification-recovery.mjs';
import {singletons} from '../test/rc46-platform.mjs';
import {reviewReplay} from './rc88-review-replay.mjs';
import {checkAccepted} from './rc91-review-baseline.mjs';
import {decision} from './rc88-ve-parity.mjs';
import {serviceRisk,serviceBlocked} from '../public/rc88-recovery-review.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const currentWorker='e3fa36db621ae2bf5e5969e9fe93c8c17e6566df99ebca02fdf891ae4bbe89fb';
const engine='40a31346953fff3a723f4c8750436431ae5513e7e85cc87792ca728fd7f86ef0';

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
 return async function compare(base,change,undo,version,risk=null){
  for(const [name,text] of Object.entries({base,change,undo}))writeFileSync(join(root,name),text,{mode:0o600});
  const p=spawnSync(bin,['merge','base','change','--rollback','undo','--strict','--target',version],
   {cwd:root,encoding:'utf8',timeout:10000,maxBuffer:4194304});
  assert.ok(!p.error&&!p.signal&&(risk?[0,1]:[1,2]).includes(p.status));
  const cli=JSON.parse(p.stdout);
  ctx.result=null;
  await ctx.onmessage({data:{strict:true,mode:9,base,change,network:'',target:version+'\n'+undo}});
  const wasm=structuredClone(ctx.result);
  assert.deepEqual(decision(cli),decision(wasm));
  assert.deepEqual(cli.manual_rollback,wasm.manual_rollback);
  assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[cli.status]);
  for(const r of [cli,wasm]){
   assert.deepEqual([r.forward_status,r.rollback_gate.source,r.rollback_gate.verified,r.change_report.decision],
    [risk?'PASS':'REVIEW','supplied',!!risk&&r.status==='PASS','BLOCK']);
   if(risk){
    assert.ok(serviceBlocked(r,risk));
    if(r.status==='PASS'){
     if(risk==='ASM_ASSOCIATION'||risk==='ASM_DISABLED'){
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
     assert.equal(r.manual_rollback.coverage.gap_count,0);
    }
   }
   const sums=r.change_report.sha256;
   assert.deepEqual([sums.baseline,sums.proposal,sums.rollback],[hash(base),hash(change),hash(undo)]);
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
   for(const r of await compare(base,change,undo,row.version,risk)){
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
    for(const r of await compare(base,change,bad,row.version,risk)){
     assert.equal(r.status,'FAIL');
     assert.equal(r.manual_rollback.matches_baseline,false);
     assert.ok(r.manual_rollback.residual_objects.includes(line.slice(7)));
     assert.ok(r.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
    }
   }
   cases.push({...result,inverse:hash(undo),outcome:'STRUCTURAL_ONLY',
    historicalStrict:row.strict,currentStrict:risk?'PASS':'REVIEW',decision:'BLOCK',risk,
    omissions:commands.length===1?0:commands.length,wrongTarget:commands.length===1});
  }
  return {engine,worker:currentWorker,historicalWorker:review.worker,version:review.version,build:review.build,status:'HOLD',
   deploymentEnabled:false,rollbackVerified:false,freshDeviceEvidence:false,
   limitations:['Both builds share the Rust model. Byte equality covers the synthetic stanza reconstruction only.',
    'No effective defaults, secrets, service state or appliance restoration were verified.'],
   structural:cases.filter(r=>r.outcome==='STRUCTURAL_ONLY').length,
   missingPrior:cases.filter(r=>r.outcome==='MISSING_PRIOR').length,
   omissions:cases.reduce((n,r)=>n+r.omissions,0),wrongTargets:cases.filter(r=>r.wrongTarget).length,cases};
 }finally{rmSync(root,{recursive:true,force:true})}
}
if(import.meta.main)console.log(JSON.stringify(await inverseAudit(),null,2));
