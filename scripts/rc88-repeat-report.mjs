// Independent offline comparison of the two attended RC.88 merge runs.
// Receipts carry the guard result, not the private before/after samples.
// This checks consistency only. It cannot establish new device state.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {fullForecast} from '../test/rc88-full-trial.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {checkRecorded} from './rc88-predict.mjs';

const all=[0,1,2,3,4,5,6];
const hash=b=>createHash('sha256').update(b).digest('hex');
const canonical=r=>JSON.stringify(r,null,2)+'\n';
const load=path=>{
 const text=readFileSync(path,'utf8').replaceAll('\r\n','\n');
 const record=JSON.parse(text);
 assert.ok(text===canonical(record),'Non-canonical receipt');
 return record;
};
const previous=load('test/rc88-full-report.json');
assert.equal(hash(canonical(previous)),'74e8ad468df22c8168c1a2ebf4321c0a5716570a6e6eef3807cfde686210854e');
const engine=hash(readFileSync('offline/bin/linux-x86_64/bigip-offline'));
assert.equal(engine,previous.engine);

function validateParts(parts){
 assert.ok(Array.isArray(parts)&&parts.length>0&&parts.length<=7);
 for(const [i,p] of parts.entries())assert.ok(all.includes(p)&&(i===0||p>parts[i-1]),
  'Select distinct partitions 0 through 6 in increasing order');
}

export async function compareRepeat(records){
 const parts=records.map(r=>r.part);
 validateParts(parts);
 const seen=new Set(previous.receipts.map(r=>r.evidence));
 let end=previous.receipts.at(-1).finished;
 const inputs=new Set(),receipts=[],diagnostics=[];
 const totals={accepted:0,rejected:0,warnings:0,pass:0,fail:0,review:0};
 const profiles={};
 const now=Date.now();
 for(const record of records){
  const {part,started,finished,evidence}=record;
  const prior=load('test/rc88-full-live-'+part+'.json');
  assert.equal(hash(canonical(prior)),previous.receipts[part].digest);
  const model=await fullForecast(part);
  // Recompute the input digest and strict predictions from the pinned corpus.
  // checkRecorded requires both profiles, the unchanged flag, and all holds.
  checkRecorded(prior,engine,model);
  checkRecorded(record,engine,model);
  assert.ok(started>end&&finished<=now,'Overlapping, stale or future observation');
  assert.ok(!seen.has(evidence),'Reused evidence');
  seen.add(evidence);
  end=finished;
  assert.deepEqual(record.profiles,prior.profiles);
  const cases=selectCases('rc88-full-asm-'+part);
  for(const {sha256} of cases){
   assert.ok(!inputs.has(sha256));
   inputs.add(sha256);
  }
  for(const [i,{modules}] of record.profiles.entries()){
   const counts=profiles[modules]??={accepted:0,rejected:0,warnings:0,pass:0,fail:0,review:0};
   for(const [ordinal,outcome] of record.reports[i].entries()){
    const label=modules+' declaration '+cases[ordinal].index;
    const original=prior.reports[i][ordinal];
    // Record a changed diagnostic only for the reviewed reference and
    // verify that pointing to the declared pool is the sole repair.
    if(cases[ordinal].index===284&&modules==='apm,ltm'&&outcome[2]==='01020036'){
     assert.deepEqual(original,[1,'MCPD_REJECTED','01020056']);
     assert.deepEqual(outcome,[1,'MCPD_REJECTED','01020036']);
     assert.deepEqual(record.reports[0][ordinal],original);
     assert.equal(cases[ordinal].text.replace('pool /Common/qa_absent ','pool /Common/qa_pool '),cases[88].text);
     assert.equal(cases[88].index,282);
     for(const rows of record.reports)assert.deepEqual(rows[88],[0,'ACCEPTED']);
     diagnostics.push({index:284,modules,prior:original[2],current:outcome[2],correction:282});
    }else{
     assert.deepEqual(outcome,original,label+' changed from first run');
     assert.deepEqual(outcome,record.reports[0][ordinal],label+' differs between VEs');
    }
    const native=outcome[1],strict=record.predictions[i][ordinal];
    assert.notEqual(native,'INCONCLUSIVE');
    const category=native==='ACCEPTED'?'accepted':native.endsWith('_WARNING')?'warnings':'rejected';
    assert.ok(strict==='REVIEW'||(strict==='PASS'&&category==='accepted')||
     (strict==='FAIL'&&category==='rejected'),label+' conflicts with strict decision');
    counts[category]++;
    counts[strict.toLowerCase()]++;
   }
  }
  receipts.push({part,started,finished,evidence,digest:hash(canonical(record))});
 }
 for(const counts of Object.values(profiles)){
  assert.equal(counts.accepted+counts.rejected+counts.warnings,inputs.size);
  assert.equal(counts.pass+counts.fail+counts.review,inputs.size);
  for(const key of Object.keys(totals))totals[key]+=counts[key];
 }
 const complete=parts.length===7;
 if(complete){
  assert.equal(inputs.size,1353);
  assert.deepEqual(totals,{accepted:2068,rejected:626,warnings:12,pass:1557,fail:262,review:887});
 }
 return {complete,parts,receipts,profiles,diagnostics,checks:inputs.size*2,totals,
  validationOnly:true,unchanged:true,rollbackVerified:false,deploymentEnabled:false};
}

export async function repeatReport(parts=all){
 validateParts(parts);
 const records=parts.map(part=>{
  const receipt=load('test/rc88-repeat-live-'+part+'.json');
  assert.equal(receipt.part,part);
  return receipt;
 });
 return compareRepeat(records);
}

if(import.meta.main){
 const args=process.argv.slice(2);
 assert.ok(args.every(s=>/^[0-6]$/.test(s)),'Expected partition numbers 0 through 6');
 const summary=await repeatReport(args.length?args.map(Number):all);
 console.log(JSON.stringify(summary));
}
