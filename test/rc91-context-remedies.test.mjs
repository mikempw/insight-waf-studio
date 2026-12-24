// A recorded correction requires an accepted, byte-identical declaration.
// Keep renamed fixtures and explicit context substitutions separate.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {buildService} from '../public/rc91-service-builder.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import extended from '../public/rc91-extended-data.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=text=>createHash('sha256').update(text).digest('hex');
const raw=read('./rc91-ve-matrix-contexts.json');
const receipt=JSON.parse(raw);
const version='17.5.1.6',build='0.0.25',profiles=['asm,ltm','apm,ltm'];
await prepareFull();
const rows=selectCases('rc88-full-asm-contexts');
const listeners=selectCases('rc88-full-asm-listeners');
const explicit=selectCases('rc88-full-asm-explicit');
const explicitRaw=read('./rc91-ve-matrix-explicit.json');
const explicitReceipt=JSON.parse(explicitRaw);
const listenerRaw=read('./rc91-ve-matrix-listeners.json');
const listenerReceipt=JSON.parse(listenerRaw);
const acceptedListeners=new Set(['tcp:all','tcp http','tcp:all http:all',
 'tcp http clientssl:clientside serverssl:serverside websecurity','http websecurity']);
const accepted=row=>{
 const [family,id]=row.module.split('/');
 return family==='listener'?acceptedListeners.has(id):['forward','web-http'].includes(id);
};
const references=new Map(rows.filter(accepted).map(row=>[row.text,row]));
const rename=(text,prefix)=>text.replaceAll('/Common/ctx91_','/Common/'+prefix+'_');

function checkReceipt(part,data,inputs){
 assert.equal(data.part,part);
 assert.deepEqual([data.version,data.build],[version,build]);
 assert.deepEqual(data.profiles.map(p=>p.modules),profiles);
 assert.deepEqual([data.validationOnly,data.unchanged,data.deploymentEnabled],[true,true,false]);
 assert.equal(data.inputs,hash(JSON.stringify(inputs.map(r=>r.sha256))));
 assert.deepEqual(data.reports.map(r=>r.length),[inputs.length,inputs.length]);
 assert.deepEqual(inputs,selectCases('rc88-full-apm-'+part));
}

function repair(row,prefix,profile){
 const [family,id]=row.module.split('/');
 const text=rename(row.text,prefix);
 if(family==='listener'){
  if(accepted(row))return null;
  // Restrict the edit to TCP or HTTP. TLS sides must stay directional.
  if(/(?:tcp|http):(?:client|server)side/.test(id))
   return text.replace(/(\/Common\/(?:tcp|http) \{ context )(?:client|server)side /,'$1all ');
  const after=id.startsWith('tcp ')?'/Common/tcp { }':'profiles {';
  return text.replace(after,after+' /Common/http { }');
 }
 const keys=family.split('+');
 const options={prefix,profile,asm:keys.includes('asm'),apm:keys.includes('apm'),
  afm:keys.includes('afm'),dns:keys.includes('gtm'),net:keys.includes('net')};
 const draft=buildService({...options,context:id});
 assert.equal(draft.proposal,text);
 assert.equal(draft.customized,prefix!=='ctx91');
 assert.equal(draft.target,accepted(row)?null:id);
 if(accepted(row))return null;
 const restoreHttp=id==='web-no-http';
 const fixed=buildService({...options,context:restoreHttp?'web-http':'forward'});
 const [name,side]=id.split('-');
 const edited=restoreHttp?text.replace('/Common/tcp { }','/Common/tcp { } /Common/http { }'):
  text.replace('/Common/'+name+' { context '+side+' }','/Common/'+name+' { }');
 assert.equal(fixed.proposal,edited);
 assert.equal(fixed.target,null);
 return edited;
}

test('each profile has 69 accepted references and 171 rejected inputs with exact accepted repairs',()=>{
 assert.equal(hash(raw),'6f29b7e3c8a5374aaf2889d213f705edcee1bb93ee120c248ec74a54d63c29d6');
 checkReceipt('contexts',receipt,rows);
 assert.equal(references.size,69);
 for(const [p,profile] of profiles.entries()){
  const measured=[],supplement=[];
  assert.equal(receipt.reports[p].length,240);
  for(const row of rows){
   const expected=accepted(row)?[0,'ACCEPTED']:[1,'MCPD_REJECTED','01070734'];
   assert.deepEqual(receipt.reports[p][row.index],expected,row.module);
   const edited=repair(row,'ctx91',profile);
   if(accepted(row))continue;
   assert.notEqual(row.text,edited);
   const original=references.get(edited);
   const ref=original??listeners.find(r=>r.text===edited);
   assert.ok(ref,row.module);
   assert.equal(hash(edited),ref.sha256);
   assert.deepEqual((original?receipt:listenerReceipt).reports[p][ref.index],[0,'ACCEPTED']);
   if(!original)supplement.push(row.module);
   measured.push(row.index);
  }
  assert.equal(measured.length,171);
  assert.deepEqual(supplement,['listener/tcp websecurity',
   'listener/tcp clientssl:clientside websecurity','listener/tcp serverssl:serverside websecurity']);
 }
});

test('both profiles accepted all five minimal Web Security probes after restoring HTTP alone',()=>{
 const plan=read('./rc91-listeners-plan.json');
 assert.equal(hash(plan),'ef38cc99ad29ab48f3f2698cdab0a9ae10cf3109d2a53d4978e342e58bd75289');
 assert.equal(hash(listenerRaw),'e45cafdf5da40f1f5fef9c5f012ed3bd877c353d2daeb828f3db31c5051c5e03');
 checkReceipt('listeners',listenerReceipt,listeners);
 assert.equal(JSON.parse(plan).results[0].inputs,listenerReceipt.inputs);
 assert.equal(listeners.length,10);
 const originals=new Set(rows.map(r=>r.sha256));
 assert.equal(listeners.filter(r=>!originals.has(r.sha256)).length,3);
 for(const [i,row] of rows.slice(233,238).entries()){
  const before=listeners[2*i],after=listeners[2*i+1];
  assert.equal(before.sha256,row.sha256);
  assert.equal(before.module,row.module+'/original');
  assert.equal(after.module,row.module+'/http');
  assert.equal(after.text.replace(' /Common/http { }',''),before.text);
  for(const [p,profile] of profiles.entries()){
   assert.equal(repair(row,'ctx91',profile),after.text);
   assert.deepEqual(listenerReceipt.reports[p][before.index],[1,'MCPD_REJECTED','01070734']);
   assert.deepEqual(listenerReceipt.reports[p][after.index],[0,'ACCEPTED']);
  }
 }
});

test('both VEs accepted all 16 previously unknown APM references and rejected each HTTP omission',()=>{
 const plan=read('./rc91-explicit-plan.json');
 assert.equal(hash(explicitRaw),'13b4f58c2830efc404340bc6b14c305406b526bd93c9e6b52a222b307b715761');
 checkReceipt('explicit',explicitReceipt,explicit);
 assert.equal(hash(plan),'9390bf7809aa8facefbc48ef35445006ab9e8fa5196d43434b0971840484edae');
 const [original]=JSON.parse(plan).results;
 assert.equal(original.part,'explicit');
 assert.equal(original.inputs,hash(JSON.stringify(explicit.map(r=>r.sha256))));
 assert.equal(original.rows.length,2);
 for(const forecast of original.rows){
  assert.equal(forecast.strict,'R'.repeat(32));
  assert.equal(forecast.forecast,'?R'.repeat(16));
 }
 const implicit=rows.filter(row=>row.module.includes('+apm')&&row.module.includes('/web-'));
 assert.equal(explicit.length,32);
 assert.deepEqual(explicit.map(r=>r.module),implicit.map(r=>r.module));
 for(const [i,row] of explicit.entries()){
  assert.equal(row.text.replaceAll(' { context all }',' { }'),implicit[i].text);
  assert.ok(row.text.includes('/Common/tcp { context all }'));
  if(i%2===0)assert.equal(row.text.replace(' /Common/http { context all }',''),explicit[i+1].text);
  const expected=i%2===0?[0,'ACCEPTED']:[1,'MCPD_REJECTED','01070734'];
  for(const p of [0,1]){
   assert.deepEqual(explicitReceipt.reports[p][i],expected);
   assert.deepEqual(explicitReceipt.reports[p][i],receipt.reports[p][implicit[i].index]);
  }
 }
});

function worker(file){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:value=>ctx.result=structuredClone(value)};
 runInNewContext(read('../public/'+file),ctx);
 return async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  assert.ok(ctx.result&&!ctx.result.error,ctx.result?.error);
  return ctx.result;
 };
}
const strict=worker('offline-worker.js'),predict=worker('rc88-native-worker.js');
async function check(profile,change,ok,recorded,label,finished=receipt.finished){
 const base=modeledBaseline(profile);
 const input={base,change,target:version};
 const tx=await strict({...input,mode:1,strict:true,network:''});
 const candidate=await predict(input);
 const attached=bindForward(tx,candidate);
 assert.equal(candidate.strict,tx.status);
 assert.equal(candidate.proposal,hash(change));
 assert.equal(candidate.baseline,hash(base));
 assert.deepEqual(candidate.findings,tx.findings.map(f=>f.code));
 for(const flag of ['nativeVerified','eligible','deploymentEnabled'])assert.equal(candidate[flag],false);
 if(tx.status==='FAIL'){
  assert.equal(attached,null);
  assert.equal(candidate.result.code,'STRICT_FAILURE');
  assert.ok(tx.findings.some(f=>f.level==='FAIL'));
 }else{
  assert.equal(attached.source,'RUST_MODEL');
  assert.equal(attached.eligible,false);
  assert.equal(attached.prediction,candidate.result.prediction);
 }
 if(ok)assert.ok(['MODELED_PASS','ACCEPTANCE_POSSIBLE'].includes(candidate.result.prediction),label);
 else{
  assert.equal(candidate.result.prediction,'REJECTION_RISK',label);
  assert.equal(tx.rollback_gate.verified,false,label);
  assert.equal(tx.change_report.decision,'BLOCK',label);
 }
 const ref=matrixLookup({version,build,modules:profile,baselineSha256:hash(base),proposalSha256:hash(change)});
 const report=await recordedMerge(base,change,profile,version,tx);
 assert.equal(report.eligible,false);
 assert.equal(report.match,recorded,label);
 if(!ok)assert.equal(report.blocked,true);
 if(!recorded){
  assert.equal(ref,null);
  assert.equal(report.record,undefined);
  assert.equal(report.comparison.source,'MODEL_ONLY');
  assert.deepEqual(report.comparison.codes,[]);
  return;
 }
 assert.equal(ref.recordedAt,new Date(finished).toISOString());
 assert.equal(ref.exact,true);
 assert.equal(ref.eligible,false);
 assert.equal(ref.native,ok?'ACCEPTED':'MCPD_REJECTED');
 assert.deepEqual(ref.codes,ok?[]:['01070734']);
 assert.deepEqual(ref.peerCodes,ref.codes);
 assert.deepEqual(report.comparison.codes,ref.codes);
 assert.equal(report.comparison.source,'RECORDED_VE');
}

test('480 profile-bound forecasts retain the paired context results, including strict failures',async()=>{
 assert.equal(extended.receipts.contexts,hash(raw));
 for(const profile of profiles)for(const row of rows)
  await check(profile,row.text,accepted(row),true,profile+'/'+row.module);
});

test('the listener supplement preserves the first verification time for the seven repeated inputs',async()=>{
 assert.equal(extended.receipts.listeners,hash(listenerRaw));
 const originals=new Set(rows.map(r=>r.sha256));
 for(const profile of profiles)for(const row of listeners){
  const time=originals.has(row.sha256)?receipt.finished:listenerReceipt.finished;
  await check(profile,row.text,row.index%2===1,true,profile+'/'+row.module,time);
 }
});

test('the corrected APM forecasts agree with both explicit-context runs',async()=>{
 assert.equal(extended.receipts.explicit,hash(explicitRaw));
 for(const profile of profiles)for(const row of explicit)
  await check(profile,row.text,accepted(row),true,profile+'/'+row.module,explicitReceipt.finished);
});

test('unseen service and listener names have model-only forecasts and model-only repairs',async()=>{
 const prefix='Region-W_702';
 for(const profile of profiles){
  const repaired=new Set();
  for(const row of rows){
   const change=rename(row.text,prefix);
   assert.notEqual(hash(change),row.sha256);
   await check(profile,change,accepted(row),false,profile+'/'+row.module);
   if(!accepted(row))repaired.add(repair(row,prefix,profile));
  }
  // Most repairs point to a renamed reference already tested above. In
  // three cases HTTP must be restored with the original TLS choices intact.
  const checked=new Set([...references.keys()].map(text=>rename(text,prefix)));
  const extra=[...repaired].filter(change=>!checked.has(change));
  assert.equal(extra.length,3);
  for(const change of extra)await check(profile,change,true,false,change);
 }
});

test('explicit context all preserves the implicit TCP and HTTP behavior in all 32 synthetic masks',async()=>{
 for(const profile of profiles){
  const seen=new Set();
  for(const row of rows.filter(r=>!r.module.startsWith('listener/'))){
   const implicit=rename(row.text,'Explicit_702');
   const change=implicit.replaceAll(/(\/Common\/(?:tcp|http)) \{ \}/g,'$1 { context all }');
   assert.notEqual(change,implicit);
   assert.equal(change.replaceAll(' { context all }',' { }'),implicit);
   await check(profile,change,accepted(row),false,profile+'/'+row.module);
   seen.add(hash(change));
  }
  assert.equal(seen.size,224);
 }
});
