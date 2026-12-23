// Re-run pinned recorded VE cases through the installed Linux CLI and the
// bundled WASM worker. No addresses, credentials or appliance connections.
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runInNewContext} from 'node:vm';
import {refresh,replayBase} from '../test/rc30-coverage.mjs';
import snapshot from '../public/qualification-data.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const binary=fileURLToPath(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url));
const worker=readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
const manualFailure='delete ltm node /Common/qa_rc88_missing_dependency\n';
export function decision(r){
 assert.equal(r.mode,'merge');
 assert.equal(r.strict,true);
 assert.equal(r.native_verified,false);
 assert.equal(r.rollback_gate.required,true);
 return [r.status,r.forward_status,r.rollback_gate,r.generated_rollback?.script,
  r.manual_rollback?.matches_baseline,r.change_report?.sha256,[...new Set(r.findings.map(f=>f.code))].sort()];
}
export async function evaluate(){
 const bytes=readFileSync(binary),engine=hash(bytes);
 assert.equal(engine,'873d0801429a2b4c67d701a2c04ffe11d37905d93b11af099f69d6b9842cf4d7');
 assert.equal(hash(worker),snapshot.engine);
 const db=new DatabaseSync(':memory:');
 const root=mkdtempSync(join(tmpdir(),'studio-ve-'));
 const inputs=new Map(),rows=[],result=[];
 const w={TextEncoder,TextDecoder,atob,postMessage:r=>w.result=r};
 runInNewContext(worker,w);
 try{
  // Execute only the pinned bytes. The WSL checkout can change during a run.
  const executable=join(root,'bigip-offline');
  writeFileSync(executable,bytes,{mode:0o500,flag:'wx'});
  await refresh(db,undefined,(id,text)=>inputs.set(id,text));
  const ids=new Map(db.prepare('SELECT batch, ordinal, case_id FROM observations').all().map(o=>[o.batch+' #'+o.ordinal,o.case_id]));
  for(const row of snapshot.rows){
   if(row.status!=='ACCEPTED'||row.sources.every(s=>s[0]==='VCMP'))continue;
   const ref=row.sources[0][1],id=ids.get(ref);
   assert.ok(id&&row.sources.every(s=>ids.get(s[1])===id));
   const change=inputs.get(id),base=replayBase(id);
   assert.equal(id,['17.5.1.6','0.0.25',row.modules,hash(change)].join('/'));
   assert.ok(!change.includes('qa_rc88_missing_dependency'));
   rows.push(id);
   writeFileSync(join(root,'baseline'),base,{mode:0o600});
   writeFileSync(join(root,'proposal'),change,{mode:0o600});
   async function run(undo){
    const args=['merge','baseline','proposal','--strict','--target',row.version];
    if(undo){
     writeFileSync(join(root,'undo'),undo,{mode:0o600});
     args.push('--rollback','undo');
    }
    const p=spawnSync(executable,args,{cwd:root,encoding:'utf8',timeout:10000,maxBuffer:4194304});
    assert.ok(!p.error&&!p.signal&&[0,1,2].includes(p.status),ref);
    const cli=JSON.parse(p.stdout);
    w.result=null;
    await w.onmessage({data:{mode:undo?9:1,strict:true,base,change,network:'',target:row.version+(undo?'\n'+undo:'')}});
    const browser=structuredClone(w.result);
    assert.deepEqual(decision(cli),decision(browser),ref);
    assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[browser.status],ref);
    return browser;
   }
   const initial=await run();
   assert.equal(initial.status,row.verdict,ref);
   assert.equal(initial.rollback_gate.verified,!!row.rollback,ref);
   if(row.rollback){
    assert.ok(await boundMergeRecovery(initial,base,change),ref);
    const replay=await run(initial.generated_rollback.script);
    assert.equal(replay.status,'PASS',ref);
    assert.equal(replay.manual_rollback.matches_baseline,true,ref);
    assert.equal(replay.rollback_gate.verified,true,ref);
    assert.equal(replay.rollback_gate.source,'supplied',ref);
   }
   const bad=await run(manualFailure);
   assert.notEqual(bad.status,'PASS',ref);
   assert.equal(bad.rollback_gate.verified,false,ref);
   result.push({workflow:row.sources[0][0],ref,verdict:initial.status,modules:row.modules});
  }
  assert.equal(hash(readFileSync(binary)),engine);
  assert.equal(new Set(rows).size,1066);
  assert.equal(rows.length,1066);
  const totals=cases=>({accepted:cases.length,replayed:cases.filter(c=>c.verdict==='PASS').length,
   review:cases.filter(c=>c.verdict==='REVIEW').length,invalidInverseBlocked:cases.length});
  assert.deepEqual(totals(result),{accepted:1066,replayed:993,review:73,invalidInverseBlocked:1066});
  return {scope:'VE',version:'17.5.1.6',build:'0.0.25',offline:true,freshDeviceEvidence:false,
   deploymentEnabled:false,engine,worker:hash(worker),inputs:hash(JSON.stringify(rows)),...totals(result),
   workflows:Object.fromEntries(Object.entries(Object.groupBy(result,r=>r.workflow)).map(([key,value])=>[key,totals(value)]))};
 }finally{db.close();rmSync(root,{recursive:true,force:true})}
}
if(import.meta.main)console.log(JSON.stringify(await evaluate(),null,2));
