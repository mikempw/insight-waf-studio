// Never transfer a supplemental inverse to the original held file.
// The declarations below are the frozen 398 AFM reviews, not new inputs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

test('only the omitted argument requests generation, an empty supplied inverse stays blocked',async()=>{
 const base=modeledBaseline('asm,ltm');
 for(const [mode,proposal] of [
  ['transaction','create ltm node /Common/qa_a address 192.0.2.81'],
  ['merge','ltm node /Common/qa_a { address 192.0.2.81 }\n']
 ]){
  const {inspect}=editInspector(process.env.RC91_NATIVE_REPLAY==='1',mode);
  const generated=await inspect(base,proposal);
  assert.deepEqual([generated.status,generated.rollback_gate.source,generated.rollback_gate.verified],
   ['PASS','generated',true]);
  for(const undo of ['','\n']){
   const tx=await inspect(base,proposal,undo);
   assert.deepEqual([tx.status,tx.rollback_gate.source,tx.rollback_gate.verified,tx.change_report.decision],
    ['ERROR','supplied',false,'BLOCK']);
  }
 }
});

function supplemental(text){
 const modules=['afm','ltm',/^apm /m.test(text)?'apm':'asm'];
 for(const [prefix,module] of [
  ['security anti-fraud ','fps'],['ltm profile analytics ','avr'],['ltm lsn-pool ','cgnat'],
  ['pem policy ','pem'],['apm url-filter ','swg'],['security dos ','asm'],['security log ','asm'],
  ['asm policy ','asm'],['/Common/websecurity ','asm'],['apm url-filter ','asm']
 ])if(text.includes(prefix))modules.push(module);
 return modeledBaseline([...new Set(modules)].join(','));
}

test('restore only the AFM model that supplied the complete dependencies',async()=>{
 await prepareFull();
 const {inspect}=editInspector(process.env.RC91_NATIVE_REPLAY==='1','merge');
 const files=[...selectCases('rc88-full-asm-fwattached'),...selectCases('rc88-full-asm-fwother').slice(0,148)];
 assert.equal(new Set(files.map(f=>f.sha256)).size,398);
 const counts={review:0,restored:0,omitted:0,wrong:0,empty:0};
 for(const {text,sha256} of files){
  const base=supplemental(text),tx=await inspect(base,text);
  assert.equal(tx.change_report.sha256.proposal,sha256);
  if(/^apm url-filter /m.test(text)){
   assert.equal(tx.status,'REVIEW');
   assert.equal(tx.rollback_gate.verified,false);
   assert.equal(tx.change_report.decision,'BLOCK');
   assert.ok(tx.findings.some(f=>f.code==='OPAQUE'&&f.object.startsWith('apm url-filter ')));
   counts.review++;
   continue;
  }
  assert.equal(tx.status,'PASS',sha256);
  assert.ok(await boundMergeRecovery(tx,base,text));
  for(const original of ['asm,ltm','apm,ltm'])
   assert.equal(await boundMergeRecovery(tx,modeledBaseline(original),text),false);
  const script=tx.generated_rollback.script;
  const lines=script.trimEnd().split('\n');
  const full=await inspect(base,text,script);
  assert.equal(full.manual_rollback.matches_baseline,true);
  assert.ok(full.rollback_gate.verified&&!full.native_verified);
  counts.restored++;
  for(const [index,line] of lines.entries()){
   assert.match(line,/^delete /);
   for(const [type,commands] of [['omitted',lines.toSpliced(index,1)],['wrong',lines.with(index,line+'_absent')]]){
    const attempt=await inspect(base,text,commands.join('\n'));
    if(!commands.length){
     assert.equal(attempt.status,'ERROR');
     assert.equal(attempt.rollback_gate.source,'supplied');
     assert.equal(attempt.rollback_gate.verified,false);
     counts.empty++;
    }else{
     assert.equal(attempt.status,'FAIL',sha256);
     assert.equal(attempt.rollback_gate.verified,false);
     assert.equal(attempt.manual_rollback.matches_baseline,false);
     assert.ok(attempt.manual_rollback.residual_objects.includes(line.slice(7)),sha256);
    }
    counts[type]++;
   }
  }
 }
 assert.deepEqual(counts,{review:15,restored:383,omitted:1646,wrong:1646,empty:19});
});
