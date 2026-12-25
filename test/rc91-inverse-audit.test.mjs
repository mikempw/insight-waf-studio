import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {start,readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {accessProbeControls,checkAuditIndexes,inverseControls,warningControls} from '../scripts/rc91-inverse-audit.mjs';

test('inverse audit refuses either stale index before writing a partial report',()=>{
 const current={activeStrictWorker:createHash('sha256').update('worker').digest('hex')};
 const stale={activeStrictWorker:'old'};
 checkAuditIndexes('worker',current,current);
 assert.throws(()=>checkAuditIndexes('worker',current,stale),/extended index/);
 assert.throws(()=>checkAuditIndexes('worker',stale,current),/matrix index/);
});

const script='delete ltm virtual /Common/front\ndelete ltm pool /Common/back\n';
const tx=(status,match)=>({
 status,native_verified:false,rollback_gate:{verified:status==='PASS',source:'supplied'},
 manual_rollback:{matches_baseline:match},findings:status==='ERROR'?[{code:'INPUT'}]:[]
});

test('inverse audit keeps structural and strict evidence separate and drops every step',async()=>{
 for(const status of ['PASS','REVIEW']){
  const observed=[];
  const counts=await inverseControls(tx(status,true),script,async attempt=>{
   observed.push(attempt);
   return attempt===script?tx(status,true):tx('FAIL',false);
  });
  assert.deepEqual(counts,{omissions:2,wrong:1});
  assert.deepEqual(observed,[script,'delete ltm pool /Common/back\n','delete ltm virtual /Common/front\n',
   script.replace('/Common/front','/Common/missing_control_front')]);
 }
});

test('a missing only step must return a blocked input error',async()=>{
 const single=script.split('\n')[0]+'\n';
 const run=async s=>s===single?tx('PASS',true):tx(s==='\n'?'ERROR':'FAIL',false);
 assert.deepEqual(await inverseControls(tx('PASS',true),single,run),{omissions:1,wrong:1});
 await assert.rejects(inverseControls(tx('PASS',true),single,async s=>s==='\n'?tx('FAIL',false):run(s)));
});

test('audit rejects a promoted structural replay, stale success and missing controls',async()=>{
 const pass=tx('PASS',true);
 await assert.rejects(inverseControls(tx('REVIEW',true),script,async()=>pass));
 for(const bad of [pass,tx('FAIL',true),tx('ERROR',false),{...tx('FAIL',false),native_verified:true},
   {...tx('FAIL',false),rollback_gate:{verified:false,source:'generated'}}]){
  await assert.rejects(inverseControls(pass,script,async s=>s===script?pass:bad));
 }
});

test('paired warnings retain original findings and require complete structural removal',async()=>{
 await prepareFull();
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const seen=new Set(),stats={};
 for(const {part} of start.results){
  const receipt=readReceipt(part);
  for(const [i,row] of selectCases('rc88-full-asm-'+part).entries()){
   const warning=receipt.reports[0][i][1];
   if(!warning.endsWith('_WARNING')||seen.has(row.sha256))continue;
   seen.add(row.sha256);
   for(const modules of start.profiles){
    const base=modeledBaseline(modules);
    const run=async undo=>{
     await ctx.onmessage({data:{mode:undo?9:1,base,change:row.text,network:'',strict:true,
      target:undo?'17.5.1.6\n'+undo:'17.5.1.6'}});
     return ctx.result;
    };
    const report=await run();
    let calls=0;
    const result=await warningControls(part,i,modules,report,async undo=>{
     calls++;
     return run(undo);
    });
    assert.equal(calls,report.changes.length+2);
    assert.match(result.inverse,/^[a-f0-9]{64}$/);
    const totals=stats[warning]??=[0,0,0];
    totals[0]++;
    totals[1]+=result.omissions;
    totals[2]+=result.wrong;
    if(totals[0]!==1)continue;
    await assert.rejects(warningControls(part,i,modules,{...report,status:'PASS'},run));
    await assert.rejects(warningControls(part,i,modules,{...report,findings:[]},run));
    await assert.rejects(warningControls(part,i,start.profiles[1],report,run));
    for(const edit of [
     r=>r.rollback_gate.verified=true,
     r=>r.native_verified=true,
     r=>r.change_report.sha256.rollback=null,
     r=>r.manual_rollback.steps[0].object='ltm pool /Common/other',
     r=>r.change_report.decision='REVIEW'
    ])await assert.rejects(warningControls(part,i,modules,report,async undo=>{
     const result=await run(undo);
     edit(result);
     return result;
    }));
   }
  }
 }
 assert.deepEqual(stats,{MONITOR_WARNING:[38,238,38],APM_LOG_WARNING:[14,108,14]});
});

test('independent APM probes remove consumers first even when providers are declared late',async()=>{
 await prepareFull();
 const receipt=readReceipt('accessprobe'),{inspect}=editInspector(false,'merge');
 const totals={checks:0,omissions:0,wrong:0,late:0};
 for(const [i,row] of selectCases('rc88-full-asm-accessprobe').entries()){
  if(receipt.reports[0][i][1]!=='ACCEPTED')continue;
  for(const modules of start.profiles){
   const run=undo=>inspect(modeledBaseline(modules),row.text,undo);
   const tx=await run();
   if(tx.status==='PASS')continue;
   const complete=[];
   const result=await accessProbeControls(i,modules,tx,async undo=>{
    const report=await run(undo);
    if(report.manual_rollback.matches_baseline)complete.push(undo);
    return report;
   });
   assert.equal(complete.length,1);
   const script=complete[0],lines=script.trimEnd().split('\n');
   assert.equal(result.inverse,createHash('sha256').update(script).digest('hex'));
   assert.equal(lines.length,tx.changes.length);
   const index=prefix=>lines.findIndex(s=>s.startsWith('delete '+prefix+' '));
   const chain=['ltm virtual','apm profile access','apm policy access-policy','apm policy policy-item',
    'apm policy agent ending-deny'].map(index);
   if(row.text.includes('apm policy customization-group /Common/shop91_ui {'))
    chain.push(lines.indexOf('delete apm policy customization-group /Common/shop91_ui'));
   assert.ok(chain.every((n,k)=>n>=0&&(!k||n>chain[k-1])));
   if(row.text.indexOf('ltm virtual ')<row.text.indexOf('apm profile access ')){
    totals.late++;
    const early=lines.toSpliced(chain[1],1);
    early.unshift(lines[chain[1]]);
    const bad=await run(early.join('\n')+'\n');
    assert.equal(bad.status,'FAIL');
    assert.equal(bad.rollback_gate.verified,false);
    assert.equal(bad.manual_rollback.steps[0].status,'FAILED');
    assert.equal(bad.manual_rollback.matches_baseline,false);
   }
   if(!totals.checks){
    await assert.rejects(accessProbeControls(i,modules,{...tx,findings:[]},run));
    await assert.rejects(accessProbeControls(i,modules,{...tx,status:'PASS'},run));
    await assert.rejects(warningControls('accessprobe',i,modules,tx,run));
   }
   totals.checks++;
   totals.omissions+=result.omissions;
   totals.wrong+=result.wrong;
  }
 }
 assert.deepEqual(totals,{checks:36,omissions:385,wrong:36,late:4});
});
