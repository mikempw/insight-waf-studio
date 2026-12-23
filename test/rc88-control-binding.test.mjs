import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {refresh} from './rc30-coverage.mjs';
import {moduleCriteria} from './rc88-module-criteria.mjs';
import {controlDigest,comparison} from '../public/rc88-review.mjs';
import {compareProvisioning} from '../public/qualification.mjs';
import snapshot from '../public/qualification-data.mjs';
import filter from './rc46-filter.json' with {type:'json'};
import receipts from './rc46-recovery.json' with {type:'json'};

const {rows}=snapshot;
const originals=rows.filter(r=>r.hiddenNamespace);
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
async function inspect(data){
 worker.result=null;
 await worker.onmessage({data});
 return worker.result;
}

test('all 17 UI references resolve to the same declaration in the independent pinned VE observation index',async()=>{
 const db=new DatabaseSync(':memory:');
 try{
  await refresh(db);
  const ids=new Map(db.prepare('SELECT batch, ordinal, case_id FROM observations').all()
   .map(r=>[r.batch+' #'+r.ordinal,r.case_id]));
  assert.equal(originals.length,17);
  for(const row of originals){
   const control=row.recoveryControl,sha=controlDigest(row);
   const id=modules=>[row.version,row.build,modules,sha].join('/');
   assert.match(sha,/^[0-9a-f]{64}$/);
   assert.equal(ids.get(row.validation87.original),id(row.modules));
   assert.equal(comparison(row,rows),control.modules);
   if(control.externalObjects){
    assert.deepEqual(filter,[[id(control.modules),1]]);
   }else{
    assert.equal(ids.get(control.reference),id(control.modules));
    assert.deepEqual(receipts.filter(r=>r[0]===id(control.modules)),[[id(control.modules),'live',row.checkpoint.prefixes]]);
   }
  }
 }finally{db.close()}
});

test('same-size AFM and DNS recovery references cannot cross-link declarations in the UI or report',async()=>{
 for(const [family,wrong] of [['security firewall policy','security firewall rule-list'],['gtm pool a','gtm datacenter']]){
  const original=originals.find(r=>r.hiddenNamespace===family);
  const donor=originals.find(r=>r.hiddenNamespace===wrong);
  assert.equal(original.checkpoint.prefixes,donor.checkpoint.prefixes);
  assert.equal(original.recoveryControl.modules,donor.recoveryControl.modules);
  const altered=structuredClone(original);
  altered.recoveryControl.reference=donor.recoveryControl.reference;
  const replaced=rows.map(r=>r===original?altered:r);
  assert.equal(controlDigest(altered),null);
  assert.equal(comparison(altered,replaced),null);
  await assert.rejects(compareProvisioning(altered,inspect));
  await assert.rejects(moduleCriteria(replaced));
 }
});

test('a self-consistent worker replay of another AFM declaration cannot qualify the selected reference',async()=>{
 const original=originals.find(r=>r.hiddenNamespace==='security firewall policy');
 const donor=originals.find(r=>r.hiddenNamespace==='security firewall rule-list');
 const bad=structuredClone(original);
 bad.recoveryControl.example.change=donor.recoveryControl.example.change;
 bad.recoveryControl.undo=donor.recoveryControl.undo;
 assert.equal(comparison(bad,rows),null);
 await assert.rejects(compareProvisioning(bad,inspect));
 for(const r of originals.filter(r=>r.recoveryControl.example)){
  const altered=structuredClone(r);
  altered.recoveryControl.example.change+='\n';
  await assert.rejects(compareProvisioning(altered,inspect));
 }
});
