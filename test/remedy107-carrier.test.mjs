import {test} from 'node:test';
import assert from 'node:assert/strict';
import {carrierRemedies} from './remedy107-carrier.mjs';
import {vectors} from './extended106-trial.mjs';
import {stageVectors} from './stage106-cases.mjs';

test('carrier survey is closed, repeatable and pairs each create with its own delete',()=>{
 const rows=carrierRemedies();
 assert.equal(rows.length,10);
 assert.equal(new Set(rows.map(([id])=>id)).size,rows.length);
 assert.equal(new Set(rows.map(([,forward])=>forward)).size,rows.length);
 for(const [id,forward,inverse] of rows){
  assert.match(id,/^[a-z-]+$/);
  assert.match(forward,/^create [a-zA-Z0-9_./:{} -]{1,500}$/);
  const [,target]=forward.match(/^create ((?:gtm link|ltm lsn-pool|security anti-fraud profile|pem policy) \/Common\/qa_[a-z]+)(?: |$)/);
  assert.equal(inverse,'delete '+target);
 }
 const original=structuredClone(rows);
 rows[0][1]='changed';
 rows.pop();
 assert.deepEqual(carrierRemedies(),original);
 for(const override of [undefined,null,{},'qa_custom'])assert.throws(()=>carrierRemedies(override),/CARRIER_SURVEY_SCOPE/);
});

test('carrier controls reproduce the earlier syntax and isolate the documented NAPT separator',()=>{
 const cases=new Map(carrierRemedies().map(([id,...pair])=>[id,pair]));
 const old=new Map([...stageVectors(),...vectors('corrections')].map(([id,...pair])=>[id,pair]));
 for(const [id,control] of [['link-router','link'],['lsn-members','lsn-members'],['lsn-napt-control','lsn'],
  ['fps-description','fps'],['pem-gate','pem']])assert.deepEqual(cases.get(id),old.get(control));
 const [original,undo]=old.get('lsn');
 assert.deepEqual(cases.get('lsn-napt'),[original.replace('4000-5000','4000:5000'),undo]);
 assert.match(cases.get('lsn-napt')[0],/translation-port-range 4000:5000 /);
 for(const [id,suffix] of [['link-description','qa_link description qa'],['link-datacenter','qa_link datacenter /Common/qa_dc'],
  ['fps-default','qa_fraud'],['pem-status','qa_subscriber status enabled']])
  assert.ok(cases.get(id)[0].endsWith('/Common/'+suffix));
});
