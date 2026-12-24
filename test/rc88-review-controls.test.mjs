// Synthetic controls only. No new qualification receipts, counter observations,
// customer configuration or live rollback are produced by this test.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import snapshot from '../public/qualification-data.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {serviceQueue} from './rc88-service-queue.mjs';
import {singletons} from './rc46-platform.mjs';
import {cases86} from './rc86-cases.mjs';
import {replayBase} from './rc30-coverage.mjs';
import originals from './rc87-inputs.json' with {type:'json'};

const hash=text=>createHash('sha256').update(text).digest('hex');
const bytes=readFileSync(new URL('./recorded-rc88/offline-worker.js',import.meta.url));
assert.equal(hash(bytes),snapshot.engine);
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(bytes.toString(),worker);
async function replay(base,change,undo,destination){
 const flow=destination?JSON.stringify({source:'192.0.2.99',destination,port:443,protocol:'tcp'}):'';
 worker.result=null;
 await worker.onmessage({data:{mode:undo?9:1,strict:true,base,change,network:'',flow,
  target:'17.5.1.6'+(undo?'\n'+undo:'')}});
 const r=worker.result;
 assert.deepEqual([r.strict,r.native_verified,r.rollback_gate.required],[true,false,true]);
 const digests=r.change_report.sha256;
 assert.equal(digests.baseline,hash(base));
 assert.equal(digests.proposal,hash(change));
 if(undo)assert.equal(digests.rollback,hash(undo));
 return r;
}

async function recovered(base,change,undo){
 const generated=await replay(base,change);
 assert.ok(await boundMergeRecovery(generated,base,change));
 assert.equal(generated.generated_rollback.script,undo);
 const supplied=await replay(base,change,undo);
 assert.equal(supplied.status,'PASS');
 assert.equal(supplied.rollback_gate.verified,true);
 assert.equal(supplied.manual_rollback.matches_baseline,true);
 assert.equal(supplied.manual_rollback.residual_objects.length,0);
 assert.equal(supplied.generated_rollback.script,undo);
}

test('one /30 destination range reaches both addresses but has no qualified mask precedence or runtime counters',async()=>{
 const queue=await serviceQueue();
 assert.equal(queue.extra.length,1);
 const [extra]=queue.extra;
 assert.equal(extra.qualifiesOriginal,false);
 const control=queue.tests.find(t=>t.alternativeIndex===extra.forAlternative);
 assert.equal(control.requests.length,9);
 assert.equal(control.additionalControl,'MULTIPLE_DESTINATIONS');
 const {text}=cases86()[extra.forAlternative];
 assert.equal(hash(text),control.alternativeDigest);
 const base=replayBase('17.5.1.6/0.0.25/'+control.modules);
 const network=text.replace('198.51.100.91:443','198.51.100.88:443 mask 255.255.255.252')
  .replace('/qa_service ','/qa_range ');
 assert.match(network,/rate-limit 100 rate-limit-mode object-source-destination rate-limit-dst-mask 32/);
 const undo='delete ltm virtual /Common/qa_range\ndelete ltm pool /Common/qa_pool\n'+
  'delete ltm node /Common/qa_a\ndelete ltm node /Common/qa_b\n';
 for(const supplied of [undefined,undo]){
  const r=await replay(base,network,supplied);
  assert.equal(r.status,'REVIEW');
  assert.ok(r.findings.some(f=>f.code==='LISTENER_MASK'));
  assert.equal(r.rollback_gate.verified,false);
  if(supplied)assert.equal(r.manual_rollback.matches_baseline,true);
 }
 for(const host of [87,89,90,92]){
  const r=await replay(base,network,undefined,'198.51.100.'+host);
  assert.equal(r.status,'REVIEW');
  assert.equal(r.rollback_gate.verified,false);
  const {before,after}=r.flow;
  assert.equal(before.outcome,'NO_MATCH');
  if(host===89||host===90){
   assert.equal(after.match.destination_prefix,30);
   assert.equal(after.matching_listeners,1);
   assert.equal(after.virtual,'/Common/qa_range');
   assert.equal(after.pool,'/Common/qa_pool');
   assert.equal(after.outcome,'POOL');
  }else assert.equal(after.outcome,'NO_MATCH');
 }
});

test('independent /32 listeners restore their shared pool exactly but cannot measure grouping within one listener',async()=>{
 const base=replayBase('17.5.1.6/0.0.25/asm,ltm');
 const {text}=cases86()[24];
 const second=text.slice(text.indexOf('ltm virtual ')).replace('qa_service','qa_other').replace('.91:443','.90:443');
 const change=text+second;
 const original=await replay(base,text);
 assert.equal(await boundMergeRecovery(original,base,change),false);
 const stale=original.generated_rollback.script;
 const undo='delete ltm virtual /Common/qa_other\n'+stale;
 await recovered(base,change,undo);
 for(const bad of [stale,undo.replace('delete ltm virtual /Common/qa_service\n','')]){
  const r=await replay(base,change,bad);
  assert.equal(r.rollback_gate.verified,false);
  assert.equal(r.change_report.decision,'BLOCK');
 }
 for(const [host,name] of [[90,'qa_other'],[91,'qa_service']]){
  const r=await replay(base,change,undefined,'198.51.100.'+host);
  assert.equal(r.flow.after.virtual,'/Common/'+name);
  assert.equal(r.flow.after.match.destination_prefix,32);
  assert.equal(r.flow.after.matching_listeners,1);
  assert.equal(r.flow.rollback.matches_modeled_path,true);
  assert.equal(r.status,'REVIEW');
  assert.ok(r.findings.some(f=>f.code==='FLOW_REVIEW'));
 }
});

test('a reversible node cannot clear any platform or LDAP hold in the same change request',async()=>{
 const rows=snapshot.rows.filter(r=>r.reviewAction==='platform'||r.validation87?.template);
 assert.equal(rows.length,10);
 const side='ltm node /Common/qa_side { address 192.0.2.199 }\n';
 const remove='delete ltm node /Common/qa_side\n';
 const counts={explicit:0,omit:0,firstUse:0,template:0};
 for(const row of rows){
  const base=replayBase('17.5.1.6/0.0.25/'+row.modules);
  let before=base,after=base,change;
  if(row.validation87.template){
   const candidates=originals.filter(r=>r.sources.some(s=>s.modules===row.modules&&
    s.source+' #'+s.index===row.validation87.original));
   assert.equal(candidates.length,1);
   change=candidates[0].text;
   assert.equal(hash(change),candidates[0].sha256);
   assert.match(change,/@EPHEMERAL@/);
   counts.template++;
  }else{
   assert.equal(row.platformExample.base,base);
   change=row.platformExample.change;
   assert.equal(hash(change),row.platformExample.sha256);
   if(row.omissionControl){
    // Only a real readback could establish this prerequisite in deployment.
    before=after=base+change;
    counts.omit++;
   }else if(row.baselineControl||row.effectiveControl){
    const [,prior,,undo]=singletons.get(change.trim());
    before=base+change.split(' {')[0]+' { '+prior+' }\n';
    after=base+change;
    // Separate setting changes have a bounded prior. Restore the node
    // first in reverse order. A changed baseline invalidates the first proof.
    await recovered(before,change,undo+'\n');
    const initial=await replay(before,change);
    assert.equal(await boundMergeRecovery(initial,before+side,change),false);
    assert.notEqual((await replay(before+side,change)).status,'PASS');
    counts.explicit++;
   }else{
    assert.equal(change,'sys provision sslo { level nominal }\n');
    counts.firstUse++;
   }
  }
  for(const mixed of [change+side,side+change]){
   for(const supplied of [undefined,remove]){
    const r=await replay(before,mixed,supplied);
    assert.notEqual(r.status,'PASS');
    assert.notEqual(r.forward_status,'PASS');
    assert.ok(r.findings.some(f=>f.code==='OPAQUE'));
    assert.equal(await boundMergeRecovery(r,before,mixed),false);
    if(row.omissionControl&&supplied){
     // The supplied inverse can restore the node even though the forward
     // result remains opaque. A rollback gate alone cannot clear review.
     assert.equal(r.manual_rollback.matches_baseline,true);
     assert.equal(r.change_report.decision,'REVIEW');
    }else assert.equal(r.rollback_gate.verified,false);
   }
  }
  // Rehearse only the independent node, with no credential or unsupported
  // provisioning request included. Its inverse must leave the rest alone.
  await recovered(after,side,remove);
  const unrelated=await replay(after,side,remove+'modify sys provision sslo level none\n');
  assert.equal(unrelated.rollback_gate.verified,false);
 }
 assert.deepEqual(counts,{explicit:4,omit:2,firstUse:1,template:3});
});
