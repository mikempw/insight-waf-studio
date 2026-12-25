import test from 'node:test';
import assert from 'node:assert/strict';
import {inverseAudit,restoredBytes} from '../scripts/rc88-review-inverse.mjs';

test('rollback byte reconstruction preserves original stanzas and exposes leftover declarations',()=>{
 const base='sys global-settings { hostname lab.example.invalid }\nsys provision ltm { level nominal }\n';
 const rule='ltm rule /Common/qa_rule {\n    when HTTP_REQUEST { return }\n}\n';
 const node='ltm node /Common/qa_node { address 192.0.2.198 }\n';
 const edits=['ltm rule /Common/qa_rule','ltm node /Common/qa_node'];
 const commands=edits.map(o=>'delete '+o);
 const steps=edits.map((object,i)=>({object,action:'delete',line:i+1,step:i+1,status:'STAGED'}));
 const report={changes:edits.map(object=>({object,action:'create'})),manual_rollback:{steps}};
 const bytes=(input=report,undo=commands.join('\n'),change=rule+node)=>restoredBytes(base,change,undo,input);
 assert.deepEqual(bytes(),Buffer.from(base));
 assert.deepEqual(bytes({...report,manual_rollback:{steps:steps.slice(0,1)}},commands[0]),Buffer.from(base+node));
 assert.throws(()=>bytes(report,commands.toReversed().join('\n')));
 assert.throws(()=>bytes(report,commands.join('\n'),node+node));
 assert.throws(()=>bytes(report,commands.join('\n'),rule+node+'unknown\n'));
 for(const mutate of [
  r=>r.changes[0].action='update',r=>r.manual_rollback.steps[0].status='FAILED',
  r=>r.manual_rollback.steps[0].object='sys provision ltm',r=>r.manual_rollback.steps[0].line=2
 ]){
  const copy=structuredClone(report);
  mutate(copy);
  assert.throws(()=>bytes(copy));
 }
});

test('original 73 holds retain strict gates across Linux CLI and WASM including every incomplete inverse',{
 skip:process.platform!=='linux'||process.arch!=='x64'?'Bundled CLI requires Linux x86_64':false
},async()=>{
 const r=await inverseAudit();
 assert.equal(r.status,'HOLD');
 assert.deepEqual([r.deploymentEnabled,r.rollbackVerified,r.freshDeviceEvidence],[false,false,false]);
 assert.deepEqual([r.structural,r.missingPrior,r.omissions,r.wrongTargets],[66,7,242,14]);
 assert.equal(r.cases.length,73);
 assert.equal(new Set(r.cases.map(c=>c.modules+'/'+c.proposal)).size,73);
 assert.equal(r.cases.filter(c=>c.template).length,3);
 const blocked=r.cases.filter(c=>c.currentStrict==='PASS');
 assert.equal(blocked.length,31);
 assert.deepEqual(blocked.filter(c=>c.risk.startsWith('ASM_')).map(c=>[c.case,c.modules,c.risk]),
  [[30,'asm,ltm','ASM_ASSOCIATION'],[31,'asm,ltm','ASM_DISABLED']]);
 assert.ok(blocked.every(c=>c.historicalStrict==='REVIEW'&&c.decision==='BLOCK'&&
  ['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE','ASM_ASSOCIATION','ASM_DISABLED'].includes(c.risk)));
 assert.equal(r.cases.filter(c=>c.currentStrict==='REVIEW'&&c.risk===null).length,35);
 for(const [i,c] of r.cases.entries()){
  assert.equal(c.case,i+1);
  assert.equal(c.rollbackVerified,false);
  assert.match(c.inverse,/^[a-f0-9]{64}$/);
  if(c.outcome==='STRUCTURAL_ONLY')assert.ok(c.omissions>1||c.wrongTarget);
  else assert.equal(c.outcome,'MISSING_PRIOR');
 }
 assert.doesNotMatch(JSON.stringify(r),/@EPHEMERAL@|\/Common\/|admin-dn|cn=reader|192\.0\.2\./i);
});
