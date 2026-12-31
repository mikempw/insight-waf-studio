import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {remedyCases,remedyScope} from './remedy107.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';
import {previewDeclaration} from '../public/operation-exercise.mjs';
import {prepare} from '../public/change-wizard.mjs';

const read=name=>readFileSync(new URL('../evidence/remedy-107-'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const raw=read('exact'),receipt=JSON.parse(raw),prior=JSON.parse(read('controls'));
const cases=remedyCases(),files=Object.fromEntries(cases.declarations);
const extra={
 'rule-vip-missing':'REJECTED 01070341:3','rule-vip':'ACCEPTED','fps-form':'ACCEPTED',
 'pem-form':'ACCEPTED','napt-original':'ACCEPTED','napt-range':'INCONCLUSIVE',
 'dns-no-vlan':'INCONCLUSIVE','dns-vlan':'INCONCLUSIVE','template-action':'ACCEPTED',
 'template-presentation':'ACCEPTED','telemetry-form':'ACCEPTED','telemetry-defaults':'ACCEPTED'
};

test('the paired rerun repeats 34 controls and adds 12 file checks on each original VE',()=>{
 assert.equal(createHash('sha256').update(raw).digest('hex'),'c368a3a1d9a43370d116aa1c95eeac629c9112d5666b8e240699a3b9ebafd31f');
 assert.equal(receipt.source,'c541caf5e11b224ddf92a98026687cfd861015b7');
 assert.equal(receipt.scope,remedyScope());
 assert.equal(receipt.version,'1.07');
 assert.equal(receipt.baselineMatched,true);
 assert.equal(receipt.managementRestored,true);
 assert.notEqual(receipt.grant,prior.grant);
 assert.equal(receipt.results.length,2);
 assert.deepEqual(cases.declarations.slice(12).map(([id])=>id),Object.keys(extra));
 assert.equal(files['rule-vip'],files['rule-detached']+files['rule-vip-missing']);
 for(const [i,row] of receipt.results.entries()){
  const first=prior.results[i];
  assert.deepEqual(row,{...first,status:'DISCARDED',cleanup:true,validationOnly:true,productionApproved:false,
   checks:[...first.checks,...Object.entries(extra).map(([id,merge])=>({id,merge}))]});
  assert.equal(row.checks.length,46);
  assert.equal(row.checks.filter(c=>c.merge==='ACCEPTED').length,15);
 }
});

for(const [module,task,id] of [
 ['ltm','iRule','rule-detached'],['irules','Rule reference','rule-detached'],
 ['lc','Link','link-alone'],['cgnat','LSN pool','lsn-merge'],
 ['cgnat','Translation settings','napt-original'],['pem','Enforcement policy','pem-form'],
 ['fps','Protection profile','fps-form']
]){
 test(module+' '+task+' renders the exact file example but never sends it as TMSH',()=>{
  const op=extendedOperation(module,task);
  const draft={module,task,object:op.object,value:op.value,address:op.address};
  assert.equal(previewDeclaration(draft),files[id]);
  for(const r of receipt.results){
   assert.equal(r.checks.find(c=>c.id===id).merge,id==='link-alone'?'REJECTED 01070178:3':'ACCEPTED');
  }
  const changed={...draft,object:'/Common/other',command:'spoof',preview:'spoof'};
  const {changes:[row],holds}=prepare([changed]);
  assert.ok(holds.length);
  assert.equal(row.command,null);
  assert.equal(row.previewFormat,'bigip.conf');
  assert.equal(row.preview,files[id].replace(op.object,changed.object));
  const invalid={...changed,object:op.object+' }\nltm rule /Common/other {'};
  assert.throws(()=>previewDeclaration(invalid));
  const bad=prepare([invalid]);
  assert.ok(bad.holds.length);
  assert.equal(bad.changes[0].preview,null);
  assert.equal(bad.changes[0].command,null);
 });
}
