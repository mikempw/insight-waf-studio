// Read RC.91 paired verify-merge receipts and replay only their accepted,
// literal DNS_SCOPE inputs in the bundled Rust/WASM worker. No device calls,
// operator inputs, generated files, or installation of synthetic baselines.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {teardown} from '../test/qualification-recovery.mjs';
import {parts,profiles,readObservation} from './rc91-matrix.mjs';
import {receiptSum,reviewed} from './rc91-matrix-index.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const target='17.5.1.6',build='0.0.25';
const seed='gtm datacenter /Common/seed91_dc { description seed }\n'+
 'gtm pool a /Common/seed91_pool { ttl 30 }\n'+
 'gtm wideip a /Common/seed91.example.invalid { pools { /Common/seed91_pool { order 0 } } }\n';
const names=tx=>[...new Set(tx.findings.map(f=>f.code))];
const kind=name=>name.split(' /')[0];
const count=values=>Object.fromEntries(Object.entries(Object.groupBy(values,x=>x)).map(([k,v])=>[k,v.length]));

function verifier(source){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(source,ctx);
 return async(base,change,undo)=>{
  ctx.tx=null;
  await ctx.onmessage({data:{base,change,strict:true,network:'',mode:undo?9:1,target:undo?target+'\n'+undo:target}});
  const tx=structuredClone(ctx.tx);
  assert.equal(tx.native_verified,false);
  assert.equal(tx.target_version,target);
  assert.ok(tx.strict&&tx.mode==='merge'&&tx.rollback_gate.required);
  const hashes=tx.change_report.sha256;
  assert.equal(hashes.baseline,sha(base));
  assert.equal(hashes.proposal,sha(change));
  if(undo){
   assert.equal(tx.rollback_gate.source,'supplied');
   assert.equal(hashes.rollback,sha(undo));
  }
  return tx;
 };
}

// Only the create-only grammar in these pinned examples is supported. Use
// the original bytes, including multiline rules, for an independent check.
function stanzas(text){
 const objects=new Map();
 for(const stanza of text.split(/(?=^[a-z])/gm)){
  const key=/^([a-z][a-z0-9_ -]*(?: \/Common\/[\w.-]+)?) \{/.exec(stanza)?.[1];
  assert.ok(key&&stanza.endsWith('}\n')&&!objects.has(key));
  objects.set(key,stanza);
 }
 assert.equal([...objects.values()].join(''),text);
 return objects;
}

function dependencies(tx){
 const map=tx.dependency_map;
 assert.equal(map.status,'COMPARED');
 const changed=new Set(map.changes.map(x=>x.id)),edges=[];
 for(const {id} of map.changes){
  for(const dep of map.after.dependencies[id]){
   // The seeded records must not satisfy a proposal's dependency.
   assert.ok(changed.has(dep));
   edges.push([map.objects[id],map.objects[dep]]);
  }
 }
 return edges;
}

// Three isolated pairs are outside the shared fixture teardown vocabulary.
// They have a named object and an unrelated datacenter, with no prior state.
const dc='gtm datacenter /Common/rc91_dc';
const extra=new Set(['auth partition qa_tenant','cm device-group /Common/rc91_group',
 'sys application service /Common/rc91_app']);
function recoveryPlan(tx,change,objects){
 if(tx.status==='PASS'){
  assert.ok(tx.generated_rollback.matches_baseline&&tx.generated_rollback.script);
  return tx.generated_rollback.script;
 }
 const reviewedPlan=teardown(change);
 if(reviewedPlan)return reviewedPlan;
 assert.equal(objects.size,2);
 assert.ok(objects.has(dc));
 const other=[...objects.keys()].find(o=>o!==dc);
 if(extra.has(other))return 'delete '+other+'\ndelete '+dc;
 assert.equal(other,'sys provision sslo');
 return null;
}

async function replay(verify,base,change,tx,edges){
 const state=stanzas(base),objects=stanzas(change);
 assert.deepEqual(tx.changes.map(c=>c.object).sort(),[...objects.keys()].sort());
 for(const {object,action} of tx.changes){
  assert.ok(action==='create'&&!state.has(object));
  state.set(object,objects.get(object));
 }
 const undo=recoveryPlan(tx,change,objects);
 if(!undo){
  // Prove that undoing the isolated datacenter cannot recover first use.
  const partial=await verify(base,change,'delete '+dc);
  assert.equal(partial.status,'FAIL');
  assert.ok(!partial.rollback_gate.verified&&names(partial).includes('ROLLBACK_INCOMPLETE'));
  assert.deepEqual(partial.manual_rollback.residual_objects,['sys provision sslo']);
  return {outcome:'MISSING_PRIOR',residual:'sys provision sslo',negativeControls:1};
 }
 const supplied=await verify(base,change,undo);
 const {steps,matches_baseline,residual_objects}=supplied.manual_rollback;
 assert.equal(supplied.status,tx.status);
 assert.equal(supplied.rollback_gate.verified,tx.status==='PASS');
 assert.ok(matches_baseline);
 assert.deepEqual(residual_objects,[]);
 const lines=undo.trimEnd().split('\n');
 assert.equal(lines.length,objects.size);
 assert.equal(steps.length,lines.length);
 const order=steps.map(({action,object,status},i)=>{
  assert.deepEqual([action,status,lines[i]],['delete','STAGED','delete '+object]);
  assert.ok(objects.has(object)&&state.delete(object));
  return object;
 });
 for(const [consumer,provider] of edges)assert.ok(order.indexOf(consumer)<order.indexOf(provider));
 assert.equal([...state.values()].join(''),base);
 // Each missing operation must be detected. For a singleton use a wrong
 // target so that an empty input cannot trigger automatic generation.
 for(const [i,object] of order.entries()){
  const bad=lines.length===1?lines[0]+'_absent':lines.filter((_,j)=>j!==i).join('\n');
  const damaged=await verify(base,change,bad);
  assert.equal(damaged.status,'FAIL');
  assert.ok(!damaged.rollback_gate.verified&&!damaged.manual_rollback.matches_baseline);
  assert.ok(damaged.manual_rollback.residual_objects.includes(object));
 }
 return {outcome:tx.status==='PASS'?'MODELED_INVERSE':'STRUCTURAL_ONLY',inverseSha256:sha(undo),
  order,negativeControls:lines.length};
}

export async function dnsChecks(){
 assert.equal(arguments.length,0);
 assert.equal(receiptSum(),reviewed);
 await prepareFull();
 const source=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 const verify=verifier(source),cases=[],seen=new Set();
 const inputs=profiles.map(modules=>{
  assert.ok(!modules.split(',').includes('gtm'));
  const base=modeledBaseline(modules),nominal=modeledBaseline(modules+',gtm');
  assert.equal(nominal.replace('sys provision gtm { level nominal }\n',''),base);
  return {modules,base,nominal,populated:nominal+seed};
 });
 for(const part of parts){
  const record=await readObservation(part);
  assert.ok(record.validationOnly&&record.unchanged&&!record.deploymentEnabled);
  assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
  const rows=selectCases('rc88-full-asm-'+part);
  for(const [index,{text,sha256}] of rows.entries()){
   assert.equal(sha(text),sha256);
   for(const [p,{modules,base,nominal,populated}] of inputs.entries()){
    const observed=record.reports[p][index];
    if(observed[1]!=='ACCEPTED')continue;
    assert.deepEqual(observed,[0,'ACCEPTED']);
    const baseline=sha(base);
    const archived=matrixLookup({version:target,build,modules,baselineSha256:baseline,proposalSha256:sha256});
    assert.equal(archived.native,'ACCEPTED');
    const standalone=part==='transport'&&[73,74].includes(index);
    if(archived.template||(!standalone&&!archived.warnings.includes('DNS_SCOPE')))continue;
    assert.ok(archived.exact&&!text.includes('@EPHEMERAL@'));
    const key=modules+'/'+sha256;
    assert.ok(!seen.has(key));
    seen.add(key);
    const original=await verify(base,text);
    assert.equal(original.status,standalone?'PASS':'REVIEW');
    assert.equal(original.rollback_gate.verified,standalone);
    assert.deepEqual(names(original),archived.warnings);
    let isolatedListener;
    if(standalone){
     assert.equal(original.change_report.decision,'BLOCK');
     assert.ok(original.change_report.factors.some(f=>f.code==='DNS_SCOPE'&&f.points===80));
     isolatedListener=await replay(verify,base,text,original,dependencies(original));
    }
    const affected=isolatedListener?.order??original.findings.filter(f=>f.code==='DNS_SCOPE').map(f=>f.object);
    const marker=await verify(nominal,text);
    const tx=await verify(populated,text);
    assert.ok(['PASS','REVIEW'].includes(tx.status));
    assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
    assert.equal(tx.baseline_objects,marker.baseline_objects+3);
    const edges=dependencies(tx);
    assert.deepEqual(edges,dependencies(marker));
    // A complete inverse for an isolated pair cannot qualify that same
    // pair once unrelated GTM inventory is present.
    const isolated=part==='pairs'&&([69,70,71].includes(index)||
     (modules==='asm,ltm'&&[72,74].includes(index)));
    let isolatedInverse;
    const access=modules==='apm,ltm'&&['stacks','transport'].includes(part)&&[20,52].includes(index);
    if(access){
     // This isolated listener has an empty APM policy. Neither access nor
     // DNS is qualified by its inverse, even on the nominal inventory.
     assert.equal(marker.status,'PASS');
     assert.equal(marker.change_report.decision,'BLOCK');
     for(const code of ['ACCESS_PROFILE_REVIEW','ACCESS_DEPENDENCIES']){
      assert.deepEqual(marker.change_report.factors.filter(f=>f.code===code).map(f=>f.points),[80]);
     }
     assert.equal(tx.status,'REVIEW');
     assert.deepEqual(names(tx),['ACCESS_PROFILE_REVIEW','ROLLBACK_REQUIRED']);
     isolatedInverse=await replay(verify,nominal,text,marker,edges);
    }else if(isolated){
     assert.equal(marker.status,'PASS');
     assert.equal(marker.rollback_gate.verified,true);
     assert.deepEqual(names(marker),[]);
     assert.equal(tx.status,'REVIEW');
     assert.deepEqual(names(tx),['OPAQUE','ROLLBACK_REQUIRED']);
     isolatedInverse=await replay(verify,nominal,text,marker,edges);
    }else{
     assert.equal(tx.status,marker.status);
     assert.deepEqual(names(tx),names(marker));
    }
    const inverse=await replay(verify,populated,text,tx,edges);
    cases.push({part,index,modules,proposalSha256:sha256,
     observation:{evidence:record.evidence,observedAt:record.finished,validationOnly:true,status:'ACCEPTED'},
     offline:{baselineSha256:baseline,scopeObjects:affected,...(standalone?{isolatedListener}:{})},
     synthetic:{nominalSha256:sha(nominal),populatedSha256:sha(populated),edges,
      scopeRemaining:names(tx).includes('DNS_SCOPE'),strict:tx.status,
      findings:tx.findings.map(f=>[f.code,f.object]),...inverse,...(access?{accessInverse:isolatedInverse}:isolated?{isolatedInverse}:{})}});
   }
  }
 }
 const synthetic=cases.map(c=>c.synthetic);
 const totals={acceptedInputs:cases.length,distinctProposals:new Set(cases.map(c=>c.proposalSha256)).size,
  byProfile:count(cases.map(c=>c.modules)),scopeRemaining:synthetic.filter(r=>r.scopeRemaining).length,
  syntheticOutcomes:count(synthetic.map(c=>c.outcome)),
  syntheticFindings:count(synthetic.flatMap(c=>[...new Set(c.findings.map(([code])=>code))])),
  dependencyEdges:count(synthetic.flatMap(c=>c.edges.map(([from,to])=>kind(from)+' -> '+kind(to)))),
  negativeControls:synthetic.reduce((n,c)=>n+c.negativeControls,0)};
 return {target,build,receiptSha256:reviewed,workerSha256:sha(source),totals,
  status:'HOLD',freshDeviceEvidence:false,deploymentEnabled:false,rollbackVerified:false,
  limits:[
   'Only exact accepted declarations with DNS_SCOPE on the two RC.91 paired profiles are counted. Baselines here are modeled inventories.',
   'Synthetic replay adds nominal GTM, then an unrelated datacenter, pool and Wide IP. No appliance evaluated those inventories.',
   'Outcome totals and omitted commands cover the populated inventory. Listener inverses apply only to their original modeled baselines. Isolated pair inverses apply only to the nominal GTM baseline.',
   'Edges are explicit modeled dependencies of changed objects. Static fallback addresses and external references do not prove service reachability.',
   'A modeled inverse restores the synthetic baseline. Structural-only deletion leaves strict review open. Missing prior provisioning requires an independent recovery mechanism.',
   'Recheck service provisioning and original state before rollback. DNS responses, traffic, failover and committed recovery remain untested by this audit.'
  ],cases};
}
if(import.meta.main){
 assert.ok(process.argv.length===2||process.argv.length===3&&process.argv[2]==='--cases');
 const {cases,...report}=await dnsChecks();
 console.log(JSON.stringify(process.argv[2]?{...report,cases}:report,null,2));
}
