// Only the original forward merges went to the two VEs. The combined
// inventory and every removal check below are offline simulations.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {accessCases} from './rc91-access-cases.mjs';
import {accessfixCases} from './rc91-accessfix-cases.mjs';
import {accessprobeCases} from './rc91-accessprobe-cases.mjs';
import {tlsfixCases} from './rc91-tlsfix-cases.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const native=process.platform==='linux'&&process.arch==='x64'&&existsSync('offline/bin/linux-x86_64/bigip-offline');
const {inspect,target:version}=editInspector(native,'merge');
const combined='apm,asm,ltm',base=modeledBaseline(combined);
const sets=[
 // part, fixed declarations, receipt digest, accepted Deny rows, number of removal commands
 ['access',accessCases,'06c4b198387e4cadb62ef079ca6e4bc2397138bf9f2ac94c04d425434d7e010f',[48],0],
 ['accessfix',accessfixCases,'c530a85d5e7cefcd06b3104da3ba71c6355bc9d2f1b9d6683a3b5393f237c7a6',[19,20,21,22,23],58],
 ['tlsfix',tlsfixCases,'3c3c3e8233bec51ba73c54f7ba3d16dd78b2ae919de98880e6b829f4b27996a0',[16,25,26,27],62],
 ['accessprobe',accessprobeCases,'7add3ca5f66afd633b94436efa151c404805d293a8d17b72d95aa45fa7dace94',[40,42,43,44,45,46,47,48,49],103]
];

function held(tx,tag){
 assert.notEqual(tx.status,'PASS',tag);
 assert.equal(tx.rollback_gate.verified,false,tag);
 assert.equal(tx.change_report.decision,'BLOCK',tag);
}
function restored(tx,tag){
 assert.equal(tx.status,'PASS',tag);
 assert.equal(tx.rollback_gate.verified,true,tag);
 assert.equal(tx.generated_rollback.matches_baseline,true,tag);
 assert.equal(tx.generated_rollback.native_verified,false,tag);
 assert.equal(tx.change_report.decision,'BLOCK',tag);
 const risks=tx.change_report.factors.filter(f=>f.points>=80);
 assert.deepEqual(risks.map(f=>[f.code,f.points]),[['APM_PAIR',80]],tag);
 assert.match(risks[0].reason,/Deny/,tag);
 assert.match(risks[0].reason,/WAF/,tag);
}

async function exerciseRemoval(tx,change,tag){
 restored(tx,tag);
 const script=tx.generated_rollback.script,lines=script.trimEnd().split('\n');
 assert.equal(tx.change_report.sha256.rollback,hash(script),tag);
 assert.equal(lines.length,tx.generated_rollback.command_count,tag);
 assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).sort(),tag);
 assert.deepEqual(lines.toSorted(),change.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort(),tag);
 assert.match(lines[0],/^delete ltm virtual /,tag);
 const ordered=(...types)=>{
  let last=-1;
  for(const type of types){
   const index=lines.findIndex(line=>line.startsWith('delete '+type+' '));
   assert.ok(index>last,tag+' '+type);
   last=index;
  }
 };
 ordered('ltm virtual','ltm policy','asm policy');
 ordered('ltm virtual','apm profile access','apm policy access-policy','apm policy policy-item','apm policy agent ending-deny');
 ordered('ltm virtual','ltm pool','ltm node');
 const replay=await inspect(base,change,script);
 restored(replay,tag);
 assert.equal(replay.rollback_gate.source,'supplied',tag);
 assert.equal(replay.manual_rollback.matches_baseline,true,tag);
 assert.deepEqual(replay.manual_rollback.residual_objects,[],tag);
 assert.deepEqual(replay.manual_rollback.steps.map(step=>[step.status,step.object]),
  lines.map(line=>['STAGED',line.slice(7)]),tag);
 // Supplying this exact script without both modules cannot confer strict recovery.
 for(const modules of profiles)held(await inspect(modeledBaseline(modules),change,script),tag);
 for(const [i,line] of lines.entries()){
  const wrong=line.replace(/\/Common\/[^ ]+$/,'/Common/unrelated_target');
  assert.notEqual(wrong,line,tag);
  for(const substitute of [[],[wrong]]){
   const bad=await inspect(base,change,lines.toSpliced(i,1,...substitute).join('\n')+'\n');
   held(bad,tag);
   assert.equal(bad.status,'FAIL',tag+' '+line);
   assert.equal(bad.manual_rollback.matches_baseline,false,tag);
   assert.ok(bad.manual_rollback.residual_objects.includes(line.slice(7)),tag+' '+line);
   assert.ok(bad.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'),tag);
   if(substitute.length)assert.equal(bad.manual_rollback.steps[i].status,'FAILED',tag+' '+wrong);
  }
 }
 return lines.length;
}

for(const [part,generate,digest,accepted,commands] of sets){
 test(part+' Deny and WAF services retain both original holds and isolate synthetic removal',async t=>{
  const cases=generate(),record=await readObservation(part);
  const receipt=readFileSync('test/rc91-ve-matrix-'+part+'.json','utf8').replaceAll('\r\n','\n');
  assert.equal(hash(receipt),digest);
  assert.equal(record.inputs,hash(JSON.stringify(cases.map(c=>hash(c.text)))));
  assert.deepEqual(record.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
  assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
  assert.deepEqual([record.validationOnly,record.unchanged,record.rollbackVerified,record.deploymentEnabled],[true,true,false,false]);
  const protectedCases=cases.filter(c=>/\/(?:waf|protected)-/.test(c.module));
  assert.equal(protectedCases.length,{access:22,accessfix:8,tlsfix:16,accessprobe:20}[part]);
  const seen=[];
  let count=0;
  for(const {text:change,index,module:tag} of protectedCases){
   const outcome=record.reports[0][index];
   assert.deepEqual(record.reports[1][index],outcome,tag);
   const tx=await inspect(base,change);
   for(const modules of profiles){
    const prior=modeledBaseline(modules);
    const ref=matrixLookup({modules,version,build:record.build,baselineSha256:hash(prior),proposalSha256:hash(change)});
    if(part==='accessprobe')assert.equal(ref,null,tag);
    const original=await inspect(prior,change);
    held(original,tag);
    assert.equal(original.status,outcome[1]==='MCPD_REJECTED'?'FAIL':'REVIEW',tag);
    if(outcome[1]==='ACCEPTED'){
     assert.equal(original.generated_rollback.status,'NOT_RUN',tag);
     if(part!=='accessprobe')assert.deepEqual([ref?.strict,ref?.native],['REVIEW','ACCEPTED'],tag);
    }
   }
   if(outcome[1]!=='ACCEPTED'){
    if(part==='accessprobe'&&index===59)assert.deepEqual(outcome,[0,'APM_LOG_WARNING']);
    else assert.equal(outcome[1],'MCPD_REJECTED',tag);
    held(tx,tag);
    continue;
   }
   if(!change.includes('apm policy agent ending-deny ')){
    assert.equal(tag,'access/waf-empty');
    assert.equal(tx.status,'PASS');
    assert.equal(tx.change_report.decision,'BLOCK');
    assert.ok(tx.change_report.factors.some(f=>f.code==='ACCESS_PROFILE_REVIEW'&&f.points===80));
    continue;
   }
   seen.push(index);
   assert.match(change,/^asm policy /m);
   assert.match(change,/^ltm virtual .*\/Common\/websecurity /m);
   if(part==='access'&&index===48){
    // The accepted logoff UI is unbound, while the agent names a missing group.
    assert.match(change,/customization-group \/Common\/path91_absent /);
    assert.equal(tx.status,'REVIEW');
    held(tx,tag);
    continue;
   }
   count+=await exerciseRemoval(tx,change,tag);
  }
  assert.deepEqual(seen,accepted);
  assert.equal(count,commands);
  t.diagnostic((native?'Native and WASM':'WASM')+' checked '+count+' omissions and '+count+' mistargets');
 });
}

test('all three accepted but unresolved logout groups offer the same service with a valid standard binding',async()=>{
 const {accessComparison}=await import('../public/rc91-access-builder.mjs');
 const {accessExamples}=await import('../public/rc91-access-examples.mjs');
 const {accessfixExamples}=await import('../public/rc91-accessfix-examples.mjs');
 const seen=[];
 for(const row of accessExamples().filter(r=>r.id.endsWith('-wrong-ui'))){
  const expected=accessfixExamples().find(r=>r.id===row.group+'-fix-classic');
  assert.equal(row.text.replace('source modern type logout','source standard type logout')
    .replace('customization-group /Common/path91_absent','customization-group /Common/path91_ui'),expected.text);
  seen.push(row.group);
  for(const modules of profiles){
   const baseline=modeledBaseline(modules);
   const alt=await accessComparison(baseline,row.text,modules);
   assert.ok(alt?.logout&&Object.isFrozen(alt));
   assert.equal(alt.text,expected.text);
   assert.equal(alt.sha256,hash(expected.text));
   assert.equal(alt.strict,modules==='apm,ltm'&&row.group!=='waf'?'PASS':'REVIEW');
   assert.ok(!alt.eligible&&!alt.rollbackVerified&&!alt.deploymentEnabled);
   assert.match(alt.advice,/still Deny/);
   for(const [original,text] of [[baseline+' ',row.text],[baseline,row.text+' '],
    [baseline,row.text.replace('path91_absent','customer_ui')],[baseline,expected.text]]){
    assert.equal(await accessComparison(original,text,modules),null);
   }
  }
 }
 assert.deepEqual(seen,['access','hook','waf']);
});
