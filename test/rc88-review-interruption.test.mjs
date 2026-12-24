// Model the state after each successful delete, retaining declaration order.
// This assumes exact readback and no concurrent writers. The synthetic state
// is never a receipt or permission to resume a partially applied transaction.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import snapshot from '../public/qualification-data.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {serviceCriteria} from './rc88-service-criteria.mjs';
import {moduleCriteria} from './rc88-module-criteria.mjs';
import {replanFixture} from './rc88-review-replan.mjs';
import {cases86} from './rc86-cases.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const bytes=readFileSync(new URL('./recorded-rc88/offline-worker.js',import.meta.url));
assert.equal(hash(bytes),snapshot.engine);
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(bytes.toString(),worker);

async function replay(base,change,undo){
 worker.result=null;
 await worker.onmessage({data:{mode:undo?9:1,strict:true,base,change,network:'',
  target:'17.5.1.6'+(undo?'\n'+undo:'')}});
 const r=worker.result;
 assert.deepEqual([r.mode,r.strict,r.native_verified,r.rollback_gate.required,r.rollback_gate.source],
  ['merge',true,false,true,undo?'supplied':'generated']);
 const digests=r.change_report.sha256;
 assert.equal(digests.baseline,hash(base));
 assert.equal(digests.proposal,hash(change));
 if(undo)assert.equal(digests.rollback,hash(undo));
 return r;
}

function blocked(r){
 assert.notEqual(r.status,'PASS');
 assert.equal(r.change_report.decision,'BLOCK');
 assert.equal(r.rollback_gate.verified,false);
 assert.equal(r.rollback_gate.status,'BLOCKED');
}
async function restored(base,change,script){
 const r=await replay(base,change,script);
 assert.equal(r.status,'PASS');
 assert.equal(r.generated_rollback.script,script);
 assert.equal(r.manual_rollback.matches_baseline,true);
 assert.equal(r.manual_rollback.residual_objects.length,0);
 assert.equal(r.rollback_gate.verified,true);
}

// Compare the new plan only with the state that includes the survivors.
// Success here cannot clear the original hold or establish service behavior.
async function separatePlan(base,text,survivors,stale){
 const {baseline,change,created}=replanFixture(base,text,survivors);
 assert.equal(baseline,base+survivors);
 const r=await replay(baseline,change);
 assert.ok(await boundMergeRecovery(r,baseline,change));
 assert.equal(await boundMergeRecovery(r,base,change),false);
 assert.equal(await boundMergeRecovery(r,baseline,text),false);
 const script=r.generated_rollback.script;
 assert.deepEqual(script.trimEnd().split('\n').sort(),created.map(k=>'delete '+k).sort());
 await restored(baseline,change,script);
 blocked(await replay(baseline,change,stale));
 // A valid inverse must not touch an unrelated object or the old orphan.
 const old=survivors.split(' {')[0];
 blocked(await replay(baseline,change,script+'delete '+old+'\n'));
 const occupied=change.split('\n')[0]+'\n';
 blocked(await replay(baseline+occupied,change,script));
 assert.throws(()=>replanFixture(base+occupied,text,survivors),{code:'ERR_ASSERTION'});
}

async function alternatives(){
 const service=await serviceCriteria(),modules=await moduleCriteria(),inputs=cases86();
 assert.equal(service.trials.length+modules.cases.length,73);
 const unique=new Map();
 for(const trial of service.trials){
  const {text}=inputs[trial.alternativeIndex];
  assert.equal(hash(text),trial.alternativeDigest);
  assert.equal(trial.rollbackVerified,false);
  const base='sys global-settings { hostname lab.example.invalid }\n'+
   trial.modules.split(',').map(m=>'sys provision '+m+' { level nominal }\n').join('');
  unique.set(trial.modules+'/'+trial.alternativeDigest,{base,text,kind:'service'});
 }
 assert.equal(unique.size,22);
 const all=[...unique.values()];
 // LDAP templates, singletons and no-ops have no object deletion sequence.
 for(const entry of modules.cases.filter(c=>c.offline==='OTHER_PROFILE_ONLY')){
  const rows=snapshot.rows.filter(r=>r.modules===entry.modules&&r.validation87?.original===entry.source);
  assert.equal(rows.length,1);
  const {example,undo}=rows[0].recoveryControl;
  assert.equal(hash(example.change),entry.sha256);
  all.push({base:example.provisioned,text:example.change,kind:'module',undo});
 }
 assert.equal(all.length,38);
 return all;
}

const fixtures=await alternatives();
test('interrupted rollback requires the exact surviving declarations and rejects stale cleanup and blind retry',async()=>{
 const counts={service:0,module:0,apmHeld:0,dnsHeld:0};
 for(const {base,text,kind,undo} of fixtures){
  const original=await replay(base,text);
  assert.ok(await boundMergeRecovery(original,base,text));
  const full=original.generated_rollback.script;
  if(undo)assert.equal(full,undo);
  await restored(base,text,full);
  const commands=full.trimEnd().split('\n');
  // Only pinned declarations start at column zero. Preserve multiline iRules.
  const parts=text.split(/(?=^(?:ltm|asm|apm|gtm|security|pem) )/gm);
  assert.equal(commands.length,parts.length);
  assert.deepEqual(new Set(commands),new Set(parts.map(p=>'delete '+p.split(' {')[0])));
  for(let i=1;i<commands.length;i++){
   const remaining=commands.slice(i);
   const live=parts.filter(p=>remaining.includes('delete '+p.split(' {')[0]));
   assert.equal(live.length,remaining.length);
   const survivors=live.join(''),tail=remaining.join('\n')+'\n';
   assert.equal(await boundMergeRecovery(original,base,survivors),false);
   const stale=await replay(base,survivors,full);
   blocked(stale);
   assert.equal(stale.manual_rollback.matches_baseline,false);
   blocked(await replay(base+survivors,text,full));
   const fresh=await replay(base,survivors);
   const orphan=survivors.startsWith('apm policy ')&&!survivors.includes('\napm profile ');
   const poolOnly=survivors.startsWith('gtm pool a ')&&live.length===1;
   if(orphan||poolOnly){
    blocked(fresh);
    blocked(await replay(base,survivors,tail));
    assert.equal(fresh.generated_rollback.script,undefined);
    if(orphan)assert.ok(fresh.findings.some(f=>f.code==='APM_PAIR'));
    await separatePlan(base,text,survivors,tail);
    counts[orphan?'apmHeld':'dnsHeld']++;
   }else{
    assert.ok(await boundMergeRecovery(fresh,base,survivors));
    assert.equal(fresh.generated_rollback.script,tail);
    await restored(base,survivors,tail);
    counts[kind]++;
   }
  }
 }
 assert.deepEqual(counts,{service:102,module:4,apmHeld:4,dnsHeld:1});
});

test('new baseline ownership forbids deleting pre-existing dependencies even when their declarations match exactly',async()=>{
 const counts={retained:0,held:0};
 for(const {base,text} of fixtures.filter(f=>f.kind==='service')){
  const original=await replay(base,text);
  const full=original.generated_rollback.script;
  const parts=text.split(/(?=^(?:ltm|asm) )/gm);
  for(let i=1;i<parts.length;i++){
   const existing=parts.slice(0,i);
   const drifted=base+existing.join(''),remainder=parts.slice(i).join('');
   assert.equal(await boundMergeRecovery(original,drifted,text),false);
   blocked(await replay(drifted,text,full));
   blocked(await replay(drifted,remainder,full));
   const retry=await replay(drifted,text);
   const fresh=await replay(drifted,remainder);
   assert.equal(retry.status,fresh.status);
   const expected=full.trimEnd().split('\n').filter(line=>
    !existing.some(p=>line==='delete '+p.split(' {')[0])).join('\n')+'\n';
   if(text.includes('asm policy ')){
    blocked(retry);
    blocked(fresh);
    assert.equal(fresh.generated_rollback.script,undefined);
    blocked(await replay(drifted,remainder,expected));
    await separatePlan(base,text,existing.join(''),full);
    counts.held++;
   }else{
    for(const [r,change] of [[retry,text],[fresh,remainder]]){
     assert.ok(await boundMergeRecovery(r,drifted,change));
     assert.equal(r.generated_rollback.script,expected);
     await restored(drifted,change,expected);
    }
    counts.retained++;
   }
  }
 }
 assert.deepEqual(counts,{retained:16,held:86});
});
