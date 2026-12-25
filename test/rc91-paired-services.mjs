import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {readObservation,profiles} from '../scripts/rc91-matrix.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
const target='17.5.1.6';
const sha=text=>createHash('sha256').update(text).digest('hex');
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
function worker(name){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:v=>ctx.tx=structuredClone(v)};
 runInNewContext(read('../public/'+name),ctx);
 return async data=>{
  ctx.tx=null;
  await ctx.onmessage({data});
  assert.ok(ctx.tx&&!ctx.tx.error,ctx.tx?.error);
  return ctx.tx;
 };
}
const verify=worker('offline-worker.js'),predict=worker('rc88-native-worker.js');

export function pairedServices({scope,prefix,total,catalog,data,find,draftFor,alternative,service}){
 const all=Object.values(data).flat();
 const parts=Object.keys(data);
 test(scope+' examples have unique input, profile, family and request bindings',()=>{
  assert.equal(all.length,total);
  assert.equal(new Set(all.map(row=>row.text)).size,total);
  assert.equal(new Set(all.map(row=>row.id)).size,total);
  for(const cases of catalog){
   assert.throws(()=>cases('unreviewed'));
   for(const {module,text,index,sha256} of cases()){
    const [part,id]=module.split('/');
    assert.equal(sha256,sha(text));
    const example=data[part][index];
    assert.equal(example.text,text);
    assert.equal(example.id,id);
    assert.equal(find(text).group,example.group);
    for(const profile of profiles){
     const draft=draftFor(id,profile);
     assert.equal(draft.base,modeledBaseline(profile));
     assert.equal(draft.text,text);
     assert.ok(text.includes(draft.request.destination+':'+draft.request.port+' '));
    }
   }
  }
  assert.throws(()=>draftFor(all[0].id,'other'));
  assert.throws(()=>draftFor('unknown',profiles[0]));
 });
 test(scope+' corrections preserve group, target and transport and independently match two accepts',async()=>{
  const outcomes=new Map();
  for(const part of parts){
   const r=await readObservation(part);
   assert.deepEqual(r.reports[0],r.reports[1]);
   for(const [i,row] of data[part].entries())outcomes.set(row.text,r.reports[0][i][1]);
  }
  for(const {text,group} of all){
   const fix=alternative(text);
   const accepted=outcomes.get(text)==='ACCEPTED';
   assert.equal(!!fix,!accepted,text);
   assert.equal(alternative(text+' '),null);
   if(accepted)continue;
   const target=find(fix.text);
   assert.equal(outcomes.get(fix.text),'ACCEPTED');
   assert.equal(group,target.group);
   assert.equal(target.id,fix.id);
   assert.ok(fix.advice);
   // No corrections may replace a backend, change TLS or detach WAF/APM.
   assert.equal(service(text),service(fix.text));
   for(const profile of profiles){
    const base=modeledBaseline(profile);
    const correction=await serviceComparison(base,text,profile);
    assert.equal(correction?.text,fix.text);
    assert.equal(correction.rollbackVerified,false);
    assert.equal(await serviceComparison(base+'\n',text,profile),null);
   }
  }
 });
 test(scope+' renaming local objects preserves advisory classes without reusing live evidence',async()=>{
  for(const part of parts){
   const receipt=await readObservation(part);
   for(const [p,profile] of profiles.entries()){
    const base=modeledBaseline(profile);
    for(const [i,{text,id}] of data[part].entries()){
     const change=text.replaceAll(prefix,'/Common/client_test_');
     const tx=await verify({base,change,mode:1,target,network:'',strict:true});
     const model=await predict({base,change,target});
     assert.equal(tx.status,model.strict);
     assert.equal(model.proposal,sha(change));
     assert.equal(model.eligible,false);
     assert.equal(model.nativeVerified,false);
     const accepted=receipt.reports[p][i][1]==='ACCEPTED';
     assert.equal(['MODELED_PASS','ACCEPTANCE_POSSIBLE'].includes(model.result.prediction),accepted,id);
     if(!accepted)assert.equal(model.result.prediction,'REJECTION_RISK',id);
     if(tx.status==='REVIEW')assert.equal(bindForward(tx,model).blocked,true);
     if(tx.status==='PASS')assert.ok(accepted&&tx.rollback_gate.verified,id);
     const stored=await recordedMerge(base,change,profile,target,tx);
     assert.equal(stored.match,false);
     assert.equal(stored.eligible,false);
     assert.equal(alternative(change),null);
     assert.equal(find(change),null);
    }
   }
  }
 });

}

export {predict};
