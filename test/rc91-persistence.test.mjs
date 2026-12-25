import test from 'node:test';
import assert from 'node:assert/strict';
import {pairedServices,predict} from './rc91-paired-services.mjs';
import {profiles} from '../scripts/rc91-matrix.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {persistenceCases} from './rc91-persistence-cases.mjs';
import {derivedCases} from './rc91-derived-cases.mjs';
import {persistenceExamples} from '../public/rc91-persistence-examples.mjs';
import {derivedExamples} from '../public/rc91-derived-examples.mjs';
import {persistenceAlternative} from '../public/rc91-persistence-alternatives.mjs';
import {persistenceDraft,persistenceForText} from '../public/rc91-persistence-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
const target='17.5.1.6';
pairedServices({
 scope:'persistence',prefix:'/Common/stick91_',total:144,
 catalog:[persistenceCases,derivedCases],data:{persistence:persistenceExamples(),derived:derivedExamples()},
 find:persistenceForText,draftFor:persistenceDraft,alternative:persistenceAlternative,
 service:t=>t.split('\n').filter(line=>!line.startsWith('ltm persistence ')).join('\n')
   .replace(/ persist \{ .*? \} \}(?= fallback-persistence| policies| source-address-translation)/,'')
   .replace(/ fallback-persistence \S+/,'')
});

test('an unmeasured access attachment, client or log setting cannot use the persistence prediction',async()=>{
 const profile='asm,ltm',base=modeledBaseline(profile);
 const {text}=persistenceDraft('combined-fallback',profile);
 for(const change of [
  text.replace('8080','8081'),
  text.replace('192.0.2.81','192.0.2.84'),
  text.replace('log-settings','other-log-setting'),
  text.replace('stick91_ap log-settings','missing_ap log-settings'),
  text.replace('/Common/clientssl { context clientside }','/Common/clientssl { context serverside }'),
  text.replace('source-address-translation','description sample source-address-translation'),
  text.replace('fallback-persistence /Common/source_addr','fallback-persistence /Common/unknown_profile')
 ]){
  assert.notEqual(change,text);
  const forecast=await predict({base,change,target});
  assert.ok(!['PERSISTENCE_SERVICE','PERSISTENCE_AMBIGUOUS'].includes(forecast.result.code));
  assert.equal(forecast.eligible,false);
  assert.equal(persistenceForText(change),null);
  assert.equal(await serviceComparison(base,change,profile),null);
 }
});

test('audit every paired acceptance and rejection, correction, omitted step and attempted early delete',async()=>{
 const report=await serviceAudit(false,['persistence','derived']);
 assert.deepEqual(report.comparisons,{
  persistence:{counts:{ACCEPTED:104,MCPD_REJECTED:112},priorUnknown:54,priorDisagreements:34,priorFalsePass:24},
  derived:{counts:{ACCEPTED:30,MCPD_REJECTED:42},priorUnknown:0,priorDisagreements:16,priorFalsePass:14}
 });
 assert.equal(report.accepted,134);
 assert.equal(report.rejected,154);
 assert.equal(Object.keys(report.corrections).length,77);
 assert.ok(Object.values(report.corrections).every(n=>n===2));
 assert.equal(report.verified,102);
 assert.equal(report.rehearsals.total,32);
 assert.equal(report.persistenceStructure.held,32);
 assert.equal(report.persistenceStructure.premature,48);
 assert.equal(report.negativeControls,512);
 assert.equal(report.persistenceStructure.omissions,232);
 assert.equal(report.committedRecovery,false);
 assert.equal(report.trafficVerified,false);
 assert.equal(report.deploymentEnabled,false);
});
