import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import snapshot from '../public/qualification-data.mjs';
import {appendReview,rehearsalGroup} from '../public/rc88-review.mjs';
import {replayBase} from './rc30-coverage.mjs';
import originals from './rc87-inputs.json' with {type:'json'};
import hidden from './rc46-hidden.json' with {type:'json'};
import receipts from './rc46-recovery.json' with {type:'json'};

const {rows}=snapshot;
const holds=rows.filter(r=>['platform','visibility','credentials'].includes(r.reviewAction));
const four=holds.filter(r=>['apm profile access','gtm wideip a'].includes(r.hiddenNamespace));
const key=(modules,text)=>'17.5.1.6/0.0.25/'+modules+'/'+createHash('sha256').update(text).digest('hex');
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);

async function replay(base,change,undo){
 worker.result=null;
 await worker.onmessage({data:{mode:undo?9:1,strict:true,base,change,network:'',
  target:'17.5.1.6'+(undo?'\n'+undo:'')}});
 const result=worker.result;
 assert.equal(result.native_verified,false);
 assert.equal(result.strict,true);
 return result;
}
function blocked(r){
 assert.notEqual(r.status,'PASS');
 assert.equal(r.rollback_gate.status,'BLOCKED');
 assert.equal(r.rollback_gate.verified,false);
}

test('only complete groups match the provisioned live receipt and both offline inverses',async()=>{
 assert.equal(holds.length,26);
 assert.equal(four.length,4);
 let partials=0;
 for(const row of holds){
  const group=await rehearsalGroup(row,rows);
  if(!four.includes(row)){
   assert.equal(group,null);
   continue;
  }
  const {example:{original,provisioned,change},undo,reference,modules}=row.recoveryControl;
  const id=key(row.modules,change),alternate=key(modules,change);
  const known=originals.find(r=>r.sources.some(s=>s.modules===row.modules&&
   s.source+' #'+s.index===row.validation87.original));
  assert.equal(known.text,change);
  assert.equal(original,replayBase(id));
  assert.equal(provisioned,replayBase(alternate));
  assert.ok(hidden.some(([k,kind])=>k===id&&kind===row.hiddenNamespace));
  assert.equal(receipts.some(([k])=>k===id),false);
  const lines=change.trimEnd().split('\n');
  assert.deepEqual(receipts.filter(([k])=>k===alternate),[[alternate,'live',lines.length]]);
  assert.deepEqual([group.modules,group.reference,group.objects],[modules,reference,lines.length]);
  assert.deepEqual([group.atomicityVerified,group.partialRecoveryVerified,group.deploymentEnabled],[false,false,false]);
  blocked(await replay(original,change,undo));
  for(const inverse of [undefined,undo]){
   const result=await replay(provisioned,change,inverse);
   assert.equal(result.status,'PASS');
   assert.equal(result.rollback_gate.verified,true);
   assert.equal(result.generated_rollback.script,undo);
   assert.equal(result[inverse?'manual_rollback':'generated_rollback'].matches_baseline,true);
  }
  for(let n=1;n<lines.length;n++){
   partials++;
   const prefix=lines.slice(0,n).join('\n')+'\n';
   assert.equal(receipts.some(([k])=>k===key(modules,prefix)),false);
   // Neither replaying the original forward over survivors nor applying the
   // entire inverse to partial creation is a validated recovery.
   blocked(await replay(provisioned,prefix,undo));
   blocked(await replay(provisioned+prefix,change,undo));
   if(n===1)blocked(await replay(provisioned,prefix));
  }
 }
 assert.equal(partials,8);
});

test('group identity includes declaration bodies, order, original scope, both baselines and recovery target',async()=>{
 for(const row of four){
  for(const edit of [
   c=>c.example.change=c.example.change.replace(' {','  {'),
   c=>c.example.change=c.example.change.trimEnd().split('\n').toReversed().join('\n')+'\n',
   c=>c.example.original+='\n',c=>c.example.provisioned+='\n',c=>c.undo+='\n',
   c=>c.modules=row.modules,c=>c.reference='unrelated'
  ]){
   const copy=structuredClone(row);
   edit(copy.recoveryControl);
   assert.equal(await rehearsalGroup(copy,rows),null);
  }
  for(const patch of [{version:'17.5.1.5'},{build:'0.0.26'},{modules:'apm'},{sources:[]},
   {status:'REJECTED'},{rollback:1},{verdict:'PASS'},{nativeRecovery:{method:'live'}}])
   assert.equal(await rehearsalGroup({...row,...patch},rows),null);
  const target=rows.find(t=>t.sources.some(s=>s[1]===row.recoveryControl.reference));
  assert.equal(await rehearsalGroup(row,[target,target]),null);
  assert.equal(await rehearsalGroup(row,[{...target,nativeRecovery:null}]),null);
 }
});

function picker(row){
 const nodes=[];
 function make(tag){
  const node={tag,ownerDocument:{createElement:make},append(){},setAttribute(k,v){this[k]=v},selectedIndex:0};
  nodes.push(node);
  return node;
 }
 appendReview(make('div'),row,rows);
 const select=nodes.find(n=>n.tag==='select'),note=nodes.find(n=>n['aria-live']==='polite');
 return {note,choose(i){select.selectedIndex=i;return select.onchange()}};
}
test('late group checks cannot replace an existing-object, drift or missing-readback hold',async()=>{
 for(const row of four){
  const before=structuredClone(row);
  const {note,choose}=picker(row);
  assert.equal(note.hidden,true);
  await choose(1);
  assert.match(note.textContent,/one atomic change.*Atomicity remains unverified.*Do not retry/);
  assert.doesNotMatch(note.textContent,/\/Common\/|delete |create /);
  for(const next of [2,3,0]){
   const pending=choose(1);
   await choose(next);
   await pending;
   assert.equal(note.hidden,next!==2);
   if(next===2)assert.match(note.textContent,/full lab inverse cannot restore/);
   else assert.equal(note.textContent,'');
  }
  assert.deepEqual(before,row);
  const copy=structuredClone(row);
  copy.recoveryControl.example.change+='\n';
  const invalid=picker(copy);
  await invalid.choose(1);
  assert.match(invalid.note.textContent,/Keep the change blocked/);
 }
});
