// Derive eligibility from both appliance receipts and a fresh worker run.
// The public lookup under test must not supply its own expected verdicts.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt,start} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {pairedHold} from '../public/rc91-held.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
import extended from '../public/rc91-extended-data.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const profiles=['asm,ltm','apm,ltm'],version='17.5.1.6',build='0.0.25';
const input=(modules,change)=>({modules,change,version,build,base:modeledBaseline(modules)});
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const archive=read('rc88-full-report.json');
assert.equal(sha(archive),'74e8ad468df22c8168c1a2ebf4321c0a5716570a6e6eef3807cfde686210854e');
const archivePins=JSON.parse(archive).receipts;

function original(part,latest){
 // The first seven groups have a separate, earlier observation. Preserve
 // its timestamp, even when the more recent validation repeated the result.
 if(!Number.isInteger(part))return latest;
 const bytes=read('rc88-full-live-'+part+'.json'),pin=archivePins[part];
 assert.equal(sha(bytes),pin.digest);
 const record=JSON.parse(bytes);
 assert.equal(record.evidence,pin.evidence);
 assert.equal(record.finished,pin.finished);
 assert.ok(record.finished<latest.finished);
 return record;
}

await prepareFull();

test('only the held side of an exact paired acceptance receives the two fresh strict decisions',
 {timeout:180000},async()=>{
 const {inspect,worker}=editInspector(false,'merge');
 assert.equal(worker,matrix.activeStrictWorker);
 assert.equal(worker,extended.activeStrictWorker);
 const seen=new Map(),outcomes={},returned=[0,0];
 let candidates=0,templates=0,withheld=0,proposals=0;
 for(const {part} of start.results){
  const list=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(list,selectCases('rc88-full-apm-'+part));
  const latest=readReceipt(part),first=original(part,latest);
  const digest=sha(JSON.stringify(list.map(c=>sha(c.text))));
  for(const r of new Set([first,latest])){
   assert.deepEqual([r.part,r.version,r.build,r.inputs,r.status],[part,version,build,digest,'HOLD']);
   assert.deepEqual(r.profiles.map(p=>p.modules),profiles);
   assert.deepEqual([r.unchanged,r.validationOnly,r.rollbackVerified,r.deploymentEnabled],[true,true,false,false]);
   assert.deepEqual(r.reports.map(side=>side.length),[list.length,list.length]);
  }
  const recordedAt=new Date(first.finished).toISOString();
  for(const [i,{text:change,sha256}] of list.entries()){
   const id=part+' #'+i;
   assert.equal(sha(change),sha256,id);
   const accepted=latest.reports.every(side=>side[i][1]==='ACCEPTED');
   if(accepted){
    for(const r of new Set([first,latest]))
     assert.deepEqual(r.reports.map(side=>side[i]),[[0,'ACCEPTED'],[0,'ACCEPTED']],id);
   }
   if(seen.has(sha256)){
    assert.equal(seen.get(sha256),accepted,id);
    continue;
   }
   seen.set(sha256,accepted);
   const template=change.includes('@EPHEMERAL@');
   if(accepted)candidates++;
   if(accepted&&template)templates++;
   if(accepted&&part==='accessprobe')withheld++;

   // Independent probes are deliberately absent from the public index.
   // Never submit credential templates to the verifier as literal changes.
   const expected=[];
   if(accepted&&!template&&part!=='accessprobe'){
    for(const modules of profiles){
     const tx=await inspect(modeledBaseline(modules),change);
     assert.ok(['REVIEW','PASS'].includes(tx.status),id);
     assert.equal(tx.rollback_gate.verified,tx.status==='PASS',id);
     const findings=[...new Set(tx.findings.map(f=>f.code))];
     if(tx.status==='REVIEW')assert.ok(findings.includes('ROLLBACK_REQUIRED'),id);
     else assert.deepEqual(findings,[],id);
     expected.push({modules,strict:tx.status,findings,recordedAt});
    }
    const key=expected.map(p=>p.strict).join('/');
    outcomes[key]=(outcomes[key]??0)+1;
   }
   for(const [index,modules] of profiles.entries()){
    const selected=await pairedHold(input(modules,change));
    if(expected[index]?.strict!=='REVIEW'){
     assert.equal(selected,null,id+' '+modules);
     continue;
    }
    const {provisioning,...hold}=selected;
    if(provisioning)assert.ok(Object.isFrozen(provisioning));
    assert.deepEqual(hold,{native:'ACCEPTED',profiles:expected,eligible:false,
     nativeVerified:false,rollbackVerified:false,deploymentEnabled:false},id+' '+modules);
    assert.ok(Object.isFrozen(selected)&&Object.isFrozen(selected.profiles));
    assert.ok(selected.profiles.every(p=>Object.isFrozen(p)&&Object.isFrozen(p.findings)));
    returned[index]++;
   }
   if(expected.some(p=>p.strict==='REVIEW'))proposals++;
  }
 }
 assert.deepEqual([seen.size,candidates,templates,withheld],[8880,4713,1,27]);
 assert.deepEqual(outcomes,{'REVIEW/REVIEW':1614,'PASS/REVIEW':176,'REVIEW/PASS':155,'PASS/PASS':2740});
 assert.deepEqual([proposals,...returned],[1945,1769,1790]);
});

test('edits, malformed text, profile swaps and unsupported targets lose the paired comparison',async()=>{
 const {text}=selectCases('rc88-full-asm-0')[0];
 const original=input('asm,ltm',text);
 const exact=await pairedHold(original);
 assert.deepEqual(exact.profiles.map(p=>p.strict),['REVIEW','PASS']);
 assert.equal(await pairedHold(input('apm,ltm',text)),null);
 for(const value of [undefined,null,{},'asm,ltm',false])assert.equal(await pairedHold(value),null);
 for(const patch of [
  {base:original.base+'\n'},{base:modeledBaseline('apm,ltm')},{base:''},{base:null},
  {base:original.base+'sys provision gtm { level nominal }\n'},
  {modules:'apm,ltm'},{modules:'ltm,asm'},{modules:'asm,apm,ltm'},{modules:['asm','ltm']},
  {version:'17.5.1.5'},{build:'0.0.24'},{version:undefined},{build:undefined},
  {change:''},{change:null},{change:123},{change:Buffer.from(text)},
  {change:'\ufeff'+text},{change:text+'\ud800'},{change:text.replaceAll('\n','\r\n')},
  {change:text+'\n'},{change:text.trimEnd()},{change:text.replace('/Common/','/Common/edited_')},
  {change:text+'@EPHEMERAL@'}
 ])assert.equal(await pairedHold({...original,...patch}),null);
 assert.throws(()=>exact.profiles[0].findings.pop(),TypeError);
 assert.deepEqual(await pairedHold(original),exact);
});
