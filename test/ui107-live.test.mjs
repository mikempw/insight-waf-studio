// Only the observed fixed transactions count. No customer authorization.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {strict as assert} from 'node:assert';
import test from 'node:test';
import {matchesUiReceipts} from './ui107-receipt.mjs';
import {pairedGroups107} from '../scripts/paired-groups107.mjs';

const bytes=readFileSync(new URL('../evidence/ui-107-live.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const record=JSON.parse(bytes);
const {trials}=record;

test('all seven fixed proposals completed browser deployment, recovery and release on each VE',()=>{
 assert.equal(createHash('sha256').update(bytes).digest('hex'),'a0169a4cf2f8e052ad71ce563d8c2794e8ed545f86e43c288f3ba13bd92548cd');
 assert.equal(matchesUiReceipts(record),true);
 assert.equal(trials.length,14);
 assert.deepEqual([...new Set(trials.map(t=>t.source))],['69bab1bc3e6ebe80a4a3c3ac30950eb44ce057f9']);
 assert.deepEqual([...new Set(trials.map(t=>t.trial))],['3eff52cde7a0318a5786a68c05bab7a629bf5072968f01425c54c14b9cfbe121']);
 const qualification=pairedGroups107();
 assert.equal(qualification.verified,true);
 for(const slot of [1,2]){
  const rows=trials.filter(t=>t.slot===slot);
  assert.deepEqual(rows.map(t=>t.result.wave).sort(),['ui-app','ui-bot','ui-cache','ui-dos','ui-filter','ui-linked','ui-resolver']);
  for(const {result} of rows){
   assert.deepEqual(result.batches[0].delivery,['RETAINED','RESTORED']);
   assert.equal(result.productionApproved,false);
  }
 }
});

test('receipts cannot transfer rollback or health results across waves or appliance slots',()=>{
 for(const mutate of [
  r=>{r.trials[0].slot=3-r.trials[0].slot},
  r=>{r.trials[0].result.batches[0]=r.trials[1].result.batches[0]},
  r=>{r.trials[0].result.batches[0].delivery.pop()},
  r=>{r.trials[0].result.batches[0].samples[3]='B'.repeat(16)},
  r=>{r.trials[0].managementRestored=false},
  r=>{r.trials[0].baselineMatched=false}
 ]){
  const changed=structuredClone(record);
  mutate(changed);
  assert.equal(matchesUiReceipts(changed),false);
 }
});
