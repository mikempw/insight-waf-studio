import test from 'node:test';
import assert from 'node:assert/strict';
import {rehearseSignature107,syntheticSignature107} from './waf107-signature.mjs';

function held(result){
 assert.equal(result.source,'SYNTHETIC_ONLY');
 for(const k of ['liveTargetChecked','nativeVerified','policyContentVerified','trafficVerified','rollbackVerified','productionApproved','deploymentEnabled'])
  assert.equal(result[k],false,k);
 assert.doesNotMatch(JSON.stringify(result),/test_vendor|qa_guard|200000001|Synthetic set|do-not-display|\/mgmt\/|signatureId/);
}
function reject(edit){
 const input=syntheticSignature107();
 edit(input);
 const result=rehearseSignature107(input);
 held(result);
 assert.equal(result.status,'BLOCK',String(edit));
 assert.equal(result.localRecoveryCompared,false);
}
function policy(row,edit){
 const doc=JSON.parse(row.exported);
 edit(doc.policy);
 row.exported=JSON.stringify(doc);
}
test('synthetic 17.5.1.6 staging edit restores the populated policy and does not imply MCPD acceptance',()=>{
 const input=syntheticSignature107(),before=structuredClone(input);
 assert.notEqual(input.applied.exported,input.original.exported);
 assert.equal(input.restored.exported,input.original.exported);
 const report=rehearseSignature107(input);
 held(report);
 assert.equal(report.status,'REVIEW');
 assert.equal(report.setting,'performStaging');
 assert.deepEqual([report.before,report.after],[true,false]);
 assert.equal(report.localForwardCompared,true);
 assert.equal(report.localRecoveryCompared,true);
 assert.deepEqual(input,before);
});
test('reject borrowed source, target, signature, transport or scope and contaminated imports',()=>{
 for(const edit of [
  s=>s.source='OBSERVED',s=>s.version='17.5.1.5',s=>s.build='0.0.26',s=>s.modules='asm,apm,ltm',
  s=>s.change.signatureId=200000002,s=>s.change.setting='enabled',s=>s.change.before=null,
  s=>s.change.after=true,s=>s.deploymentEnabled=true,s=>s.command='do-not-display',
  s=>s.imported.warningCount=1,s=>s.rollbackImported.warningCount=1,
  s=>s.imported.status='PENDING',s=>s.rollbackImported.status='FAILED',
  s=>s.imported.exported=s.original.exported,s=>s.rollbackImported.exported=s.applied.exported,
  s=>delete s.imported,s=>delete s.rollbackImported,s=>delete s.rollbackFrom
 ])reject(edit);
});
for(const phase of ['original','applied','rollbackFrom','restored']){
 test('reject incorrect, inherited, stale or ambiguous '+phase+' state',()=>{
  for(const edit of [
   r=>r.active=false,r=>r.isModified=true,r=>r.blockingMode='disabled',
   r=>delete r.installed,r=>r.installed.isUserDefined=true,r=>r.installed.revision='4',
   r=>r.selected.revision='4',r=>r.selected.signatureId=200000002,r=>delete r.selected.alarm,
   r=>r.selected.inPolicy=false,r=>r.selected.performStaging=!r.selected.performStaging,
   r=>r.selected.signatureReference.link='/mgmt/tm/asm/signatures/other',
   r=>r.selected.signatureReference.link='https://example.invalid/mgmt/tm/asm/signatures/test_vendor',
   r=>r.exported=r.exported.replace('"signatureId":','"signatureId":1,"signatureId":'),
   r=>r.exported='{"policy":"do-not-display"}'
  ])reject(s=>edit(s[phase]));
  for(const edit of [
   p=>p.name='different',p=>p.partition='other',p=>p.enforcementMode='transparent',
   p=>delete p.signatures,p=>p.signatures.shift(),p=>p.signatures[0].inPolicy='false',
   p=>p.signatures[0].signatureId='0200000001',p=>p.signatures.push({...p.signatures[0]}),
   p=>p.signatures[0].block=false,p=>p.signatures[0].alarm=false,p=>p.signatures[0].enabled=false,
   p=>delete p.signatures[0].performStaging,p=>p.signatures[0].performStaging='false',
   p=>p.signatures[0].$ref='do-not-display',p=>p.signatures[0].$action='delete',
   p=>p['signature-settings'].signatureStaging=false,p=>p['signature-settings']={$ref:'do-not-display'},
   p=>p['blocking-settings'].violations.find(r=>r.name==='VIOL_ATTACK_SIGNATURE').block=false,
   p=>p.signatures[1].alarm=true,p=>p['signature-sets'][0].block=false,p=>p.extra='do-not-display'
  ])reject(s=>policy(s[phase],edit));
 });
}
test('a corresponding but wrong imported, applied and pre-rollback export still fails the independent draft check',()=>{
 reject(s=>{
  for(const r of [s.imported,s.applied,s.rollbackFrom])policy(r,p=>p.signatures[1].block=true);
 });
 reject(s=>{
  for(const r of [s.applied,s.rollbackFrom])r.selected.performStaging=true;
  for(const r of [s.imported,s.applied,s.rollbackFrom])policy(r,p=>p.signatures[0].performStaging=true);
 });
});
