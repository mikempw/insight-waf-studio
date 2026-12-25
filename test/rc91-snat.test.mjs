import test from 'node:test';
import assert from 'node:assert/strict';
import {pairedServices,predict} from './rc91-paired-services.mjs';
import {profiles} from '../scripts/rc91-matrix.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {snatCases} from './rc91-snat-cases.mjs';
import {translationsCases} from './rc91-translations-cases.mjs';
import {snatExamples} from '../public/rc91-snat-examples.mjs';
import {translationsExamples} from '../public/rc91-translations-examples.mjs';
import {snatAlternative} from '../public/rc91-snat-alternatives.mjs';
import {snatDraft,snatForText} from '../public/rc91-snat-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
const target='17.5.1.6';
pairedServices({
 scope:'snat',prefix:'/Common/snat91_',total:148,
 catalog:[snatCases,translationsCases],data:{snat:snatExamples(),translations:translationsExamples()},
 find:snatForText,draftFor:snatDraft,alternative:snatAlternative,
 service:t=>t.split('\n').filter(line=>!line.startsWith('ltm snat')).join('\n')
  .replace(/ source-address-translation \{ [^{}]* \}/,'')
});

test('an unmeasured access attachment, client or log setting cannot use the SNAT prediction',async()=>{
 const profile='asm,ltm',base=modeledBaseline(profile);
 const {text}=snatDraft('combined-pool',profile);
 for(const change of [
  text.replace('8080','8081'),
  text.replace('192.0.2.81','192.0.2.84'),
  text.replace('log-settings','other-log-setting'),
  text.replace('snat91_ap log-settings','missing_ap log-settings'),
  text.replace('/Common/clientssl { context clientside }','/Common/clientssl { context serverside }'),
  text.replace('source-address-translation','description sample source-address-translation'),
  text.replace('fallback-persistence /Common/source_addr','fallback-persistence /Common/unknown_profile')
 ]){
  assert.notEqual(change,text);
  const forecast=await predict({base,change,target});
  assert.ok(!['SNAT_SERVICE'].includes(forecast.result.code));
  assert.equal(forecast.eligible,false);
  assert.equal(snatForText(change),null);
  assert.equal(await serviceComparison(base,change,profile),null);
 }
});


test('SNAT service audits bind original forecasts, rejected controls and dependency order to both VEs',async()=>{
 const report=await serviceAudit(false,['snat','translations']);
 assert.deepEqual(report.comparisons,{
  snat:{counts:{ACCEPTED:144,MCPD_REJECTED:72},priorUnknown:68,priorDisagreements:36,priorFalsePass:0},
  translations:{counts:{ACCEPTED:56,MCPD_REJECTED:16,INPUT_REJECTED:4,SYNTAX_REJECTED:4},priorUnknown:8,priorDisagreements:4,priorFalsePass:4}
 });
 assert.equal(report.accepted,200);
 assert.equal(report.rejected,96);
 assert.equal(Object.keys(report.corrections).length,48);
 assert.ok(Object.values(report.corrections).every(n=>n===2));
 assert.equal(report.verified,100);
 assert.equal(report.rehearsals.total,100);
 assert.equal(report.snatStructure.held,100);
 assert.equal(report.negativeControls,552);
 assert.deepEqual(report.snatStructure,{held:100,omissions:664,prematurePools:164,prematureMembers:60});
 assert.equal(report.deploymentEnabled,false);
 assert.equal(report.trafficVerified,false);
 assert.equal(report.committedRecovery,false);
});
