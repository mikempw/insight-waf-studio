import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {profiles,readObservation,comparePart,predict as replay} from '../scripts/rc91-matrix.mjs';
import {predict} from './rc91-paired-services.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {accessExamples} from '../public/rc91-access-examples.mjs';
import {accessfixExamples} from '../public/rc91-accessfix-examples.mjs';

const trials=[
 ['access','f6ca427183c521b3b2db31d9855e7f16f63259c5bebe86a4b7724720b124f81a',84,6,{ACCEPTED:12,MCPD_REJECTED:114}],
 ['accessfix','1b773258eb75db0c9331eb29611d0dd1955a34656367b87d291c880596e4b248',48,0,{ACCEPTED:30,MCPD_REJECTED:18}]
];
for(const [part,hash,unknown,disagreements,counts] of trials){
 test(part+' preserves prior forecasts, including the original no-log misclassifications',async()=>{
  const text=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(createHash('sha256').update(text).digest('hex'),hash);
  const record=await readObservation(part);
  const prior=comparePart(JSON.parse(text).results[0],record);
  assert.equal(prior.unknown.length,unknown);
  assert.equal(prior.disagreements.length,disagreements);
  if(part==='access')assert.deepEqual(prior.disagreements.map(r=>r.slice(2)),
   [17,37,58,17,37,58].map(i=>[i,'MCPD_REJECTED','W']));
  const model=(await replay([part])).results[0];
  assert.deepEqual(comparePart(model,record),{counts,unknown:[],disagreements:[],strictConflicts:[]});
  const cases=part==='access'?accessExamples():accessfixExamples();
  for(const [p,row] of model.rows.entries()){
   assert.equal(row.strict.length,cases.length);
   for(const [i,{id}] of cases.entries()){
    const decision=record.reports[p][i][1];
    assert.ok(['ACCEPTED','MCPD_REJECTED'].includes(decision));
    const modeled=profiles[p]==='apm,ltm'&&/^(access|hook)-(empty|fix-(classic|classic-localized|default|localized-default|full))$/.test(id);
    if(modeled)assert.equal(decision,'ACCEPTED',id);
    assert.equal(row.strict[i],decision==='MCPD_REJECTED'?'F':modeled?'P':'R',id);
   }
  }
 });
}

const examples=[...accessExamples(),...accessfixExamples()];
test('one setting repairs the declared logout group while preserving the fallback to Deny',async()=>{
 const find=id=>examples.find(r=>r.id===id).text;
 for(const group of ['access','hook','waf']){
  const original=find(group+'-standard'),fixed=find(group+'-fix-classic');
  assert.equal(original.replace('source modern','source standard'),fixed);
  for(const modules of profiles){
   const modeled=modules==='apm,ltm'&&group!=='waf';
   const classify=async (change,refusal=false,pass=false)=>{
    const r=await predict({base:modeledBaseline(modules),change,target:'17.5.1.6'});
    assert.equal(r.strict,refusal?'FAIL':pass?'PASS':'REVIEW');
    assert.equal(r.deploymentEnabled,false);
    assert.equal(r.nativeVerified,false);
    assert.equal(r.eligible,false);
    if(refusal){
     assert.ok(r.findings.includes('ACCESS_CUSTOMIZATION'));
     assert.ok(r.findings.includes('ROLLBACK_REQUIRED'));
     assert.equal(r.result.prediction,'REJECTION_RISK');
    }
    return r.result;
   };
   assert.equal((await classify(original,true)).code,'STRICT_FAILURE');
   assert.equal((await classify(find(group+'-no-log'),true)).code,'STRICT_FAILURE');
   assert.equal((await classify(find(group+'-wrong-ui'))).code,'ACCESS_UI_UNRESOLVED');
   for(const key of ['fix-classic','fix-full','fix-default','fix-localized-default']){
    const r=await classify(find(group+'-'+key),false,modeled);
    assert.equal(r.prediction,modeled?'MODELED_PASS':'ACCEPTANCE_POSSIBLE');
    if(modeled)assert.equal(r.code,'STRICT_PASS');
    else assert.match(r.action,/Deny/);
   }
   const custom=fixed.replaceAll('path91_','review_lab_').replaceAll('192.0.2.181','203.0.113.73')
    .replaceAll('198.51.100.181','192.0.2.63');
   assert.equal((await classify(custom,false,modeled)).prediction,modeled?'MODELED_PASS':'ACCEPTANCE_POSSIBLE');
   const unmodeled=[
    custom.replace('caption Deny','caption Unsupported'),
    custom.replace('source standard','source future'),
    custom.replace('item-type ending','item-type ending extra enabled'),
    custom.replace('type logout','type logon')
   ];
   for(const change of unmodeled)assert.equal((await classify(change)).prediction,'UNKNOWN');
  }
 }
});
