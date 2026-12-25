// Exact warning/correction pairs from rc91-warning-comparison.test.mjs.
// The receipts below qualify the merge inputs only, never these transactions.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';

const digest=x=>createHash('sha256').update(x).digest('hex');
const links=[
 [2,162,2,161],[2,163,2,161],
 ['variants',40,'followup',108],['followup',40,'remedies',44],
 ...[0,36,72].flatMap(offset=>[[3,0],[4,0],[33,32],[34,32]].map(([i,j])=>
  ['probes',offset+i,'probes',offset+j])),
 ...[17,39,61].map(i=>['cadence',i,'cadence',i+3])
];

export async function monitorInputs(){
 if(arguments.length)throw Error('Fixed monitor inputs only');
 await prepareFull();
 const catalog=new Map();
 function input(part,index,outcome){
  if(!catalog.has(part)){
   const list=selectCases('rc88-full-asm-'+part),record=readReceipt(part);
   assert.deepEqual(list,selectCases('rc88-full-apm-'+part));
   assert.deepEqual([record.part,record.status,record.version,record.build],[part,'HOLD','17.5.1.6','0.0.25']);
   assert.deepEqual(record.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
   assert.deepEqual([record.validationOnly,record.unchanged,record.rollbackVerified,record.deploymentEnabled],
    [true,true,false,false]);
   assert.equal(record.inputs,digest(JSON.stringify(list.map(c=>digest(c.text)))));
   catalog.set(part,{list,record});
  }
  const {list,record}=catalog.get(part),{text,sha256}=list[index];
  assert.equal(digest(text),sha256);
  assert.deepEqual(record.reports.map(side=>side[index]),[[0,outcome],[0,outcome]]);
  return text;
 }
 const rows=links.map(([part,index,next,j])=>{
  const change=input(part,index,'MONITOR_WARNING'),corrected=input(next,j,'ACCEPTED');
  const before=change.split('\n'),after=corrected.split('\n');
  assert.equal(before.length,after.length);
  const delta=before.flatMap((line,n)=>line===after[n]?[]:[n]);
  assert.equal(delta.length,1);
  const k=delta[0],withoutTiming=line=>line.replace(/ (interval|timeout) \d+/g,'');
  assert.match(before[k],/^ltm monitor (http|https|tcp) /);
  assert.equal(withoutTiming(before[k]),withoutTiming(after[k]));
  return Object.freeze({part,index,change,corrected});
 });
 assert.equal(new Set(rows.map(row=>row.change)).size,19);
 assert.equal(digest(JSON.stringify(rows)),'532ee53f95ffcc92cb3ae841e5a1fddc63caa6b62a7ffd02b0d4f6bc0ca56b36');
 return Object.freeze(rows);
}

// Each pinned declaration is a single line in dependency order. Preserve
// empty profile option blocks and delete children before their parents.
function commandsFor(text){
 assert.ok(text.endsWith('\n'));
 const creates=[],undo=[],names=new Set();
 for(const line of text.slice(0,-1).split('\n')){
  const match=/^(ltm (?:monitor (?:http|https|tcp)|node|pool|virtual) \/Common\/(?:qa|vx|shopwest|health91|inspect91)_[a-z]+) \{ ([a-zA-Z0-9._:/{} -]+) \}$/.exec(line);
  assert.ok(match);
  const [,key,body]=match;
  assert.ok(!names.has(key));
  names.add(key);
  const fields=body.replace('members {','members add {')
   .replace('profiles {','profiles add {').replace('persist {','persist replace-all-with {');
  const cmd='create '+key+' '+fields;
  assert.ok(cmd.length<=700);
  creates.push(cmd);
  undo.unshift('delete '+key);
 }
 assert.ok(creates.length>=5&&creates.length<=7);
 return {creates,undo};
}

export async function monitorVectors(){
 if(arguments.length)throw Error('Fixed monitor transactions only');
 const rows=[];
 const add=(id,commands)=>rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
 for(const [i,{change,corrected}] of (await monitorInputs()).entries()){
  const prefix='m'+String.fromCharCode(97+i);
  const original=commandsFor(change),fixed=commandsFor(corrected);
  assert.deepEqual(original.undo,fixed.undo);
  add(prefix+'-original',original.creates);
  add(prefix+'-remove',[...original.creates,...original.undo]);
  add(prefix+'-corrected',fixed.creates);
  add(prefix+'-corrected-remove',[...fixed.creates,...fixed.undo]);
 }
 assert.equal(rows.length,76);
 assert.equal(digest(JSON.stringify(rows)),'cd99d0d2791f114f05ce377ed36afd69538e2e7245604b5594edff51dd359cd8');
 return Object.freeze(rows);
}
