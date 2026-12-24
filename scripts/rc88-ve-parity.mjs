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
const binary=fileURLToPath(new URL('../offline/bin/rc88/bigip-offline',import.meta.url));
const worker=readFileSync(new URL('../test/recorded-rc88/offline-worker.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
const manualFailure='delete ltm node /Common/qa_rc88_missing_dependency\n';
export function decision(r){
 assert.equal(r.mode,'merge');
 assert.equal(r.strict,true);
 assert.equal(r.native_verified,false);
 assert.equal(r.rollback_gate.required,true);
 return [r.status,r.forward_status,r.rollback_gate,r.generated_rollback?.script,
  r.manual_rollback?.matches_baseline,r.change_report?.sha256,[...new Set(r.findings.map(f=>f.code))].sort()];
}
const rejected=['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'];
const warnings=['APM_LOG_WARNING','MONITOR_WARNING'];
const findings=r=>[...new Set(r.findings.map(f=>f.level+'/'+f.code))].sort();

// Preserve the distinction between a rule failure, a hold for review and
// simply blocking an invalid inverse. A REVIEW never proves native rejection.
export function auditCase(row,initial,template){
 const ref=row.sources[0][1];
 decision(initial);
 const accepted=row.status==='ACCEPTED',pass=initial.status==='PASS';
 assert.ok(accepted||rejected.includes(row.status)||warnings.includes(row.status),ref);
 assert.ok(['PASS','REVIEW','FAIL'].includes(initial.status),ref);
 assert.equal(initial.status,row.verdict,ref);
 assert.equal(initial.forward_status,initial.status,ref);
 assert.equal(row.rollback,Number(pass),ref);
 assert.deepEqual(initial.rollback_gate,{required:true,source:'generated',status:pass?'VERIFIED':'BLOCKED',verified:pass},ref);
 assert.equal(initial.generated_rollback?.matches_baseline===true,pass,ref);
 assert.deepEqual([...new Set(initial.findings.map(f=>f.code))],row.findings,ref);
 assert.ok(initial.findings.every(f=>['FAIL','REVIEW'].includes(f.level)),ref);
 assert.equal(initial.findings.some(f=>f.level==='FAIL'),initial.status==='FAIL',ref);
 assert.equal(initial.findings.some(f=>f.code==='ROLLBACK_REQUIRED'),!pass,ref);
 if(pass)assert.ok(accepted&&!template&&!row.reviewAction&&!initial.findings.length,ref);
 if(template||warnings.includes(row.status))assert.equal(initial.status,'REVIEW',ref);
 if(accepted&&!pass)assert.ok(initial.status==='REVIEW'&&row.reviewAction,ref);
 return {ref,modules:row.modules,recorded:row.status,template,forward:initial.forward_status,
  strict:initial.status,action:row.reviewAction??null,findings:findings(initial)};
}

function summarizeAudit(cases,excluded,engine){
 const by=fn=>Object.groupBy(cases,fn);
 const counts=rows=>{
  const tally=field=>Object.fromEntries(['PASS','FAIL','REVIEW'].map(k=>[k,rows.filter(x=>x[field]===k).length]));
  return {cases:rows.length,forward:tally('forward'),strict:tally('strict')};
 };
 const grouped=groups=>Object.fromEntries(Object.entries(groups).map(([key,rows])=>[key,counts(rows)]));
 const statuses=grouped(by(c=>c.recorded));
 assert.deepEqual(Object.fromEntries(Object.entries(statuses).map(([key,r])=>[key,Object.values(r.strict)])),{
  ACCEPTED:[993,0,73],MCPD_REJECTED:[0,87,172],SYNTAX_REJECTED:[0,33,17],
  INPUT_REJECTED:[0,18,10],MONITOR_WARNING:[0,0,2],APM_LOG_WARNING:[0,0,4]
 });
 const templates=cases.filter(c=>c.template),reviews=cases.filter(c=>c.recorded==='ACCEPTED'&&c.strict==='REVIEW');
 assert.equal(templates.length,4);
 assert.equal(excluded.length,2);
 const frequency={};
 for(const c of cases)for(const key of c.findings)frequency[key]=(frequency[key]??0)+1;
 return {scope:'VE',version:'17.5.1.6',build:'0.0.25',offline:true,freshDeviceEvidence:false,
  nativeVerified:false,deploymentEnabled:false,engine,worker:hash(worker),decisions:hash(JSON.stringify(cases)),
  ...counts(cases),statuses,exactInputs:grouped(Object.groupBy(cases.filter(c=>!c.template),c=>c.recorded)),templates,excluded,
  rejected:counts(cases.filter(c=>rejected.includes(c.recorded))),warnings:counts(cases.filter(c=>warnings.includes(c.recorded))),
  invalidInverseBlocked:cases.length,suppliedInverseRestored:cases.filter(c=>c.strict==='PASS').length,
  findingsByDistinctCase:frequency,acceptedReviewActions:grouped(Object.groupBy(reviews,c=>c.action)),reviews};
}

export async function evaluate({audit=false}={}){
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
  const cases=[],excluded=[];
  const observations=db.prepare('SELECT batch, ordinal, case_id, status, template FROM observations JOIN cases ON case_id=id').all();
  const remaining=new Map(observations.map(o=>[o.batch+' #'+o.ordinal,o]));
  for(const row of snapshot.rows){
   const hardware=row.sources.every(s=>s[0]==='VCMP');
   if(!audit&&(row.status!=='ACCEPTED'||hardware))continue;
   const ref=row.sources[0][1],id=ids.get(ref);
   assert.ok(id&&row.sources.every(s=>ids.get(s[1])===id));
   const template=remaining.get(ref)?.template===1;
   if(audit){
    assert.equal(row.version,'17.5.1.6');
    assert.equal(row.build,'0.0.25');
    for(const [,source] of row.sources){
     const observation=remaining.get(source);
     assert.ok(observation&&observation.status===row.status&&observation.case_id===id,source);
     remaining.delete(source);
    }
    if(hardware||row.status==='INCONCLUSIVE'){
     assert.equal(ref,hardware?'ve-verdicts #58':'ve-enabled #28');
     if(!hardware)assert.ok(!inputs.has(id)&&row.verdict===null&&row.rollback===null);
     excluded.push({ref,recorded:row.status,reason:hardware?'HARDWARE_ONLY':'NO_REPLAY_INPUT'});
     continue;
    }
   }
   const change=inputs.get(id),base=replayBase(id);
   if(audit)assert.equal(template,change.includes('@EPHEMERAL@'),ref);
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
    if(audit){
     assert.deepEqual(findings(cli),findings(browser),ref);
     assert.equal(cli.generated_rollback?.matches_baseline,browser.generated_rollback?.matches_baseline,ref);
    }
    assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[browser.status],ref);
    return browser;
   }
   const initial=await run();
   assert.equal(initial.status,row.verdict,ref);
   assert.equal(initial.rollback_gate.verified,!!row.rollback,ref);
   if(audit)cases.push(auditCase(row,initial,template));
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
  if(audit){
   assert.equal(remaining.size,0);
   assert.equal(new Set(rows).size,1409);
   assert.equal(cases.length,1409);
   assert.equal(hash(readFileSync(new URL('../test/recorded-rc88/offline-worker.js',import.meta.url),'utf8').replaceAll('\r\n','\n')),snapshot.engine);
   return summarizeAudit(cases,excluded,engine);
  }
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
if(import.meta.main){
 const args=process.argv.slice(2);
 assert.ok(!args.length||args.length===1&&args[0]==='--audit','Expected no arguments or --audit');
 console.log(JSON.stringify(await evaluate({audit:args.length===1}),null,2));
}
