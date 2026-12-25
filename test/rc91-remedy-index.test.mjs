import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {remedyIndex} from '../scripts/rc91-remedy-index.mjs';
import {readObservation,profiles} from '../scripts/rc91-matrix.mjs';
import {selectCases} from './ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {matrixLookup,fullLookup} from '../public/rc88-full-lookup.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
import historical from '../public/rc88-full-data.mjs';
import data from '../public/rc91-remedy-data.mjs';
import {adjustedExample} from '../public/rc91-remedies.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const read=path=>readFileSync(path,'utf8').replaceAll('\r\n','\n');
const receipt=await readObservation('remedies');
const rows=selectCases('rc88-full-asm-remedies');
const {version,build}=receipt;
function query(text,modules){
 return {version,build,modules,proposalSha256:hash(text),baselineSha256:hash(modeledBaseline(modules))};
}
function verifier(){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:tx=>ctx.tx=tx};
 runInNewContext(read('public/offline-worker.js'),ctx);
 return async (base,change)=>{
  ctx.tx=null;
  await ctx.onmessage({data:{base,change,mode:1,target:version,network:'',strict:true}});
  return structuredClone(ctx.tx);
 };
}

test('the supplemental index rebuilds from its paired receipt and the frozen pre-observation plan',async()=>{
 const rebuilt=await remedyIndex();
 assert.equal(rebuilt.source,read('public/rc91-remedy-data.mjs'));
 assert.deepEqual(rebuilt.counts,{ACCEPTED:100,MCPD_REJECTED:96,SYNTAX_REJECTED:4});
 assert.equal(rebuilt.links,18);
 assert.equal(data.receipt,hash(read('test/rc91-ve-matrix-remedies.json')));
 assert.equal(data.worker,receipt.worker);
 assert.equal(data.finished,receipt.finished);
 assert.equal(data.validationOnly,true);
 assert.equal(data.unchanged,true);
 assert.equal(data.deploymentEnabled,false);
 assert.equal(receipt.rollbackVerified,false);
 assert.deepEqual(data.profiles,profiles);
 assert.deepEqual(data.baselines,profiles.map(p=>hash(modeledBaseline(p))));
 assert.deepEqual(rows,selectCases('rc88-full-apm-remedies'));
 assert.equal(rows.length,100);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,100);
 assert.equal(Object.keys(data.lookup).length,91);
 assert.equal(data.results.length,182);
 for(const digest of Object.keys(data.lookup)){
  assert.ok(!Object.hasOwn(historical.lookup,digest));
  assert.ok(!Object.hasOwn(matrix.lookup,digest));
 }
});

test('every alternative and control keeps its exact VE diagnostic, prior timestamp and offline hold',async()=>{
 const verify=verifier(),prior=[],divergent=[];
 let total=0;
 for(const [i,{text,sha256}] of rows.entries()){
  assert.equal(hash(text),sha256);
  const earlier=matrix.lookup[sha256],supplement=data.lookup[sha256];
  assert.notEqual(!!earlier,!!supplement);
  if(earlier)prior.push(i);
  const [first,second]=receipt.reports.map(result=>result[i]);
  assert.deepEqual(first.slice(0,2),second.slice(0,2));
  if(first[2]!==second[2]){
   assert.deepEqual([first[2],second[2]].sort(),['01020036','01020056']);
   assert.match(text,/_absent profiles/);
   divergent.push(i);
  }
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules),input=query(text,modules);
   const [exit,native,...codes]=receipt.reports[p][i];
   const result=matrixLookup(input);
   assert.equal(fullLookup(input),null);
   assert.equal(exit,i%2);
   assert.equal(result.native,native);
   assert.equal(result.decision,i%2?'REJECTED':'ACCEPTED');
   assert.equal(result.eligible,false);
   assert.equal(result.template,false);
   assert.equal(result.conflict,false);
   assert.equal(result.exact,true);
   assert.equal(result.modules,modules);
   assert.equal(result.proposalSha256,sha256);
   assert.equal(result.baselineSha256,input.baselineSha256);
   assert.deepEqual(result.codes,codes);
   assert.ok(Object.isFrozen(result)&&Object.isFrozen(result.codes));
   if(earlier){
    assert.equal(result.peerCodes,null);
    assert.equal(Date.parse(result.recordedAt),matrix.times[earlier[0]]);
    assert.notEqual(Date.parse(result.recordedAt),receipt.finished);
    assert.deepEqual(matrix.results[earlier[p+1]],[false,native,codes,result.strict,result.warnings,[],false]);
   }else{
    assert.deepEqual(result.peerCodes,receipt.reports[1-p][i].slice(2));
    assert.ok(Object.isFrozen(result.peerCodes));
    assert.equal(Date.parse(result.recordedAt),receipt.finished);
   }
   const tx=await verify(base,text);
   assert.equal(result.strict,tx.status);
   assert.deepEqual(result.warnings,[...new Set(tx.findings.map(f=>f.code))]);
   assert.equal(result.rollback,tx.rollback_gate.verified);
   const shown=await recordedMerge(base,text,modules,version,tx);
   assert.equal(shown.match,true);
   assert.equal(shown.eligible,false);
   assert.equal(shown.comparison.nativeVerified,false);
   assert.equal(shown.comparison.deploymentEnabled,false);
   assert.deepEqual(shown.comparison.codes,codes);
   if(first[2]!==second[2]){
    assert.ok(shown.message.includes(first[2])&&shown.message.includes(second[2]));
   }
   if(i%2||i===94){
    assert.equal(shown.blocked,true);
    assert.equal(result.rollback,false);
    if(i===94)assert.equal(shown.comparison.reason,'STRICT_REVIEW');
   }else assert.equal(tx.status,'PASS');
   total++;
  }
 }
 assert.equal(total,200);
 assert.deepEqual(prior,[0,22,92,93,94,95,96,98,99]);
 assert.deepEqual(divergent,[3,23,25,27,29,33,35,37,41,43,45,65,67,71,75,79,81,83,85]);
});

test('all 18 held examples point to separately tested alternatives and matching rejected controls',()=>{
 const seen=new Set();
 assert.equal(data.examples.length,18);
 for(const {part,index,original,broken} of data.examples){
  const fixture=selectCases('rc88-full-asm-'+part).find(r=>r.index===index);
  assert.equal(fixture.text,original);
  assert.ok(!seen.has(fixture.sha256));
  seen.add(fixture.sha256);
  const {change,reason}=adjustedExample(original);
  assert.notEqual(change,original);
  assert.ok(reason.trim());
  assert.equal(hash(change),data.links[fixture.sha256]);
  const ordinal=rows.findIndex(r=>r.text===change);
  assert.ok(ordinal>=0&&ordinal%2===0);
  assert.equal(rows[ordinal+1].text,broken);
  for(const modules of profiles){
   const source=matrixLookup(query(original,modules));
   assert.equal(source.native,'ACCEPTED');
   const replayed=part==='transport'&&[73,74,91].includes(index)||
    ['variants','followup'].includes(part)&&
    ([552,553,609,895].includes(index)||modules==='asm,ltm'&&[319,320].includes(index));
   assert.equal(source.strict,replayed?'PASS':'REVIEW');
   assert.equal(source.rollback,replayed);
   assert.equal(matrixLookup(query(change,modules)).native,'ACCEPTED');
   assert.equal(matrixLookup(query(broken,modules)).decision,'REJECTED');
   assert.equal(matrixLookup(query(original+' ',modules)),null);
  }
  assert.ok(!Object.hasOwn(data.links,hash(original+' ')));
 }
 assert.deepEqual([...seen].sort(),Object.keys(data.links).sort());
 assert.equal(new Set(Object.values(data.links)).size,16);
});

test('edits, stale reports and crossed profile bindings cannot inherit a remedy receipt',async()=>{
 const verify=verifier();
 for(const {text} of rows){
  for(const [p,modules] of profiles.entries()){
   const input=query(text,modules);
   for(const patch of [
    {proposalSha256:hash(text+' ')},{baselineSha256:hash(modeledBaseline(modules)+' ')},
    {version:'17.5.1.5'},{build:'0.0.24'},{modules:profiles[1-p]},
    {modules:'ltm'},{baselineSha256:data.baselines[1-p]}
   ])assert.equal(matrixLookup({...input,...patch}),null);
  }
 }
 const modules=profiles[0],base=modeledBaseline(modules),text=rows[2].text;
 const tx=await verify(base,text);
 for(const [b,c] of [[base,text+' '],[base+' ',text],[base,rows[3].text]]){
  const stale=await recordedMerge(b,c,modules,version,tx);
  assert.equal(stale.match,false);
  assert.equal(stale.blocked,true);
  assert.equal(stale.eligible,false);
 }
 const edited=text+' ';
 const rerun=await recordedMerge(base,edited,modules,version,await verify(base,edited));
 assert.equal(rerun.match,false);
 assert.equal(rerun.comparison.source,'MODEL_ONLY');
 assert.equal(rerun.eligible,false);
});

test('an inconsistent supplemental index cannot displace matrix or historical references',()=>{
 const modules=profiles[0];
 const added=query(rows[2].text,modules),previous=query(rows[0].text,modules);
 const archived=query(selectCases('rc88-full-asm-0')[0].text,modules);
 const prior=matrixLookup(previous),old=fullLookup(archived);
 assert.ok(prior&&old&&matrixLookup(added));
 for(const [key,value] of [['validationOnly',false],['unchanged',false],['deploymentEnabled',true],
  ['worker','0'.repeat(64)],['version','17.5.1.5'],['build','0.0.24']]){
  const saved=data[key];
  try{
   data[key]=value;
   assert.equal(matrixLookup(added),null);
   assert.deepEqual(matrixLookup(previous),prior);
   assert.deepEqual(fullLookup(archived),old);
   assert.deepEqual(matrixLookup(archived),old);
  }finally{data[key]=saved}
 }
 assert.ok(matrixLookup(added));
});
