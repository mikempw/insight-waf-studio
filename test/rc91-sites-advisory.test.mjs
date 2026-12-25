import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {profiles,readObservation,comparePart,predict as replay} from '../scripts/rc91-matrix.mjs';
import {predict} from './rc91-paired-services.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {sitesExamples} from '../public/rc91-sites-examples.mjs';
import {queriesExamples} from '../public/rc91-queries-examples.mjs';

const trials=[
 ['sites','642d05fe3f19497ad3731818cd29d4566bf926774688e3f3c6fe397343e8d689',126,96,36],
 ['queries','7f6e2a0a7dc0d9617da80d15ab9c4ddb7923460d627017290f9eb137f2ff997e',42,42,30]
];
for(const [part,hash,unknown,ACCEPTED,MCPD_REJECTED] of trials){
 test(part+' preserves prior abstentions and checks current advice on both VE profiles',async()=>{
  const text=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(createHash('sha256').update(text).digest('hex'),hash);
  const record=await readObservation(part);
  const original=comparePart(JSON.parse(text).results[0],record);
  assert.equal(original.unknown.length,unknown);
  assert.deepEqual(original.disagreements,[]);
  const model=(await replay([part])).results[0];
  assert.deepEqual(comparePart(model,record),{
   counts:{ACCEPTED,MCPD_REJECTED},unknown:[],disagreements:[],strictConflicts:[]
  });
  for(const [i,row] of model.rows.entries()){
   for(const [j,[,status]] of record.reports[i].entries()){
    assert.notEqual(row.strict[j],'P');
    if(status==='ACCEPTED')assert.equal(row.strict[j],'R');
   }
  }
 });
}

const examples=[...sitesExamples(),...queriesExamples()];
const renamed=id=>examples.find(r=>r.id===id).text.replaceAll('site91_','lab_project_').replaceAll('site91.example','project.example')
 .replaceAll('198.51.100.111','192.0.2.31').replaceAll('203.0.113.53','192.0.2.53');
test('synthetic renames still resolve server-local services and query profiles without device evidence',async()=>{
 for(const modules of profiles){
  const base=modeledBaseline(modules);
  async function check(change,expected,action){
   const model=await predict({base,change,target:'17.5.1.6'});
   assert.equal(model.eligible,false);
   assert.equal(model.result.prediction,expected,model.result.code);
   if(action)assert.match(model.result.action,action);
  }
  for(const group of ['dns','ltm','waf']){
   const name=key=>renamed(group+'-'+key);
   await check(name('query-both'),'ACCEPTANCE_POSSIBLE');
   await check(name('query-alternate'),'ACCEPTANCE_POSSIBLE',/UDP/);
   await check(name('duplicate-member'),'ACCEPTANCE_POSSIBLE',/repeated/);
   await check(name('duplicate-order'),'ACCEPTANCE_POSSIBLE',/equal order/);
   for(const key of ['missing-virtual','wrong-member','missing-monitor','query-missing','query-parent']){
    await check(name(key),'REJECTION_RISK');
   }
   if(group!=='dns'){
    await check(name('mismatch-address'),'ACCEPTANCE_POSSIBLE',/address/);
    await check(name('mismatch-port'),'ACCEPTANCE_POSSIBLE',/port/);
   }
   await check(name('standard').replace('project.example','lab_project.example'),'UNKNOWN');
   await check(name('standard').replace('ttl 5','ttl 5 unusual-property enabled'),'UNKNOWN');
  }
 }
});
