// Local vector and evidence checks only. No remote runner or live credentials.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {accessVectors,accessScope} from './access107.mjs';
import {stageVectors,stageScope} from './stage106-cases.mjs';
import {vectors} from './extended106-trial.mjs';
import {reviewOnly} from '../public/access-operations.mjs';
import initial from '../evidence/extended-106-initial.json' with {type:'json'};
import corrections from '../evidence/extended-106-corrections.json' with {type:'json'};
import stages from '../evidence/stage-106-controls.json' with {type:'json'};
import merge from './rc29-apm-controls.json' with {type:'json'};
import history from './rc88-access-live.json' with {type:'json'};

const hash=text=>createHash('sha256').update(text).digest('hex');
const rows=accessVectors();
const get=id=>rows.find(([name])=>name===id);
const observed=(data,id)=>data.results.find(r=>r.modules==='apm,ltm').checks.find(c=>c.id===id);
test('scope binds ten fixed discard-only cases to exact reverse dependency order',()=>{
 assert.equal(accessScope(),'74255a0dd25b6fb7ad2123a0ed291d416e45e4600bc62e6bcc8a0530317d7d50');
 assert.equal(accessScope(),hash(JSON.stringify(rows)));
 assert.equal(rows.length,10);
 assert.equal(new Set(rows.map(([id])=>id)).size,10);
 assert.equal(new Set(rows.map(([,f])=>JSON.stringify(f))).size,10);
 assert.throws(()=>accessVectors([]));
 assert.throws(()=>accessScope('other'));
 const changed=accessVectors();
 changed[0][1].push('extra');
 changed.pop();
 assert.deepEqual(accessVectors(),rows);
 for(const [id,create,remove] of rows){
  assert.match(id,/^[a-z][a-z0-9-]*$/);
  assert.ok(create.length>=1&&create.length<=2);
  assert.equal(remove.length,create.length);
  const created=[];
  for(const cmd of create){
   const match=/^create (apm (?:policy access-policy|profile access|aaa ldap) \/Common\/qa_[a-z]+) (.+)$/.exec(cmd);
   assert.ok(match);
   assert.ok(!created.includes(match[1]));
   const reference=match[2].match(/(?:^| )access-policy (\/Common\/qa_[a-z]+)/);
   if(reference)assert.ok(created.includes('apm policy access-policy '+reference[1]));
   created.push(match[1]);
  }
  assert.deepEqual(remove,created.reverse().map(k=>'delete '+k));
  for(const cmd of [...create,...remove]){
   assert.match(cmd,/^(?:create|delete) [a-zA-Z0-9_.\/{} -]{1,500}$/);
   assert.doesNotMatch(cmd,/password|credential|admin|bind-|secret|token|virtual|listener|submit|commit|\n/i);
  }
 }
});

test('APM and SWG omitted-edge controls match the exact original proposals',()=>{
 for(const [id,prior,group,evidence,code] of [
  ['access-policy-only','access-policy','initial',initial,'01071c08'],
  ['access-profile-only','access','initial',initial,'01071146'],
  ['swg-profile-only','swg-profile','corrections',corrections,'01071146']
 ]){
  assert.equal(hash(JSON.stringify(vectors(group))),evidence.scope);
  const [,forward,reverse]=vectors(group).find(([name])=>name===prior);
  assert.deepEqual(get(id),[id,[forward],[reverse]]);
  assert.deepEqual(observed(evidence,prior),{id:prior,forward:'REJECTED '+code+':3',combined:'SKIPPED'});
 }
});

test('linked controls bind the wizard dependency and preserve the historical inverse hold',()=>{
 const [,pair,reverse]=get('access-pair');
 assert.deepEqual(pair,reviewOnly.map(op=>op.compile(op)));
 assert.deepEqual(reverse,['delete apm profile access /Common/qa_ap','delete apm policy access-policy /Common/qa_access']);
 const session=readFileSync(new URL('rc29-apm-session.conf',import.meta.url),'utf8');
 assert.match(session,/apm profile access \/Common\/qa_access \{ type ltm-apm access-policy /);
 assert.deepEqual(get('access-ltm-apm').slice(1),[[pair[0],pair[1].replace(' access-policy ',' type ltm-apm access-policy ')],reverse]);
 const [,swg,swgReverse]=get('swg-linked');
 assert.deepEqual(swg,[pair[0],pair[1].replace('qa_ap ','qa_swg type swg-explicit ')]);
 assert.deepEqual(swgReverse,['delete apm profile access /Common/qa_swg',reverse[1]]);
 const typed=history.reports.find(report=>report.accepted.includes('typed/forward'));
 assert.equal(typed.modules,'apm,ltm');
 assert.deepEqual(typed.rejected.find(r=>r.label==='typed/combined'),{label:'typed/combined',code:'01070295:3'});
 assert.equal(typed.rollbackVerified,false);
 for(const op of reviewOnly)assert.match(op.hold,/01070295/);
});

test('LDAP uses address with no bind and preserves the historical negative reference',()=>{
 const original='apm aaa ldap /Common/qa_ldap { address 192.0.2.22 }\n';
 assert.equal(merge.mode,'verify-merge');
 assert.equal(merge.rows[0].sha256,hash(original));
 assert.deepEqual(merge.rows[0].codes,['01071175']);
 assert.deepEqual(get('ldap-address-only')[1],['create '+original.replace(' { ',' ').replace(' }\n','')]);
 const [,prior,remove]=stageVectors().find(([id])=>id==='access-ldap');
 assert.equal(observed(stages,'access-ldap').forward,'STAGE_SYNTAX');
 assert.deepEqual(get('ldap-direct').slice(1),[[prior.replace(' server ',' address ')],[remove]]);
});

test('the two per-request candidates differ only in a type token and carry no claimed outcome',()=>{
 assert.equal(stageScope(),stages.scope);
 for(const id of ['per-request','per-request-policy']){
  assert.deepEqual(observed(stages,id),{id,forward:'STAGE_SYNTAX_INVALID',combined:'SKIPPED'});
 }
 const [,prior,remove]=stageVectors().find(([id])=>id==='per-request');
 for(const token of ['perflow','per-flow']){
  const candidate=get('request-'+token);
  assert.deepEqual(candidate.slice(1),[[prior.replace('type per-request','type '+token)],[remove]]);
  assert.equal(observed(stages,candidate[0]),undefined);
 }
});

import original from '../evidence/original-107.json' with {type:'json'};
import {originalScope,originalVectors} from './module106-survey.mjs';
test('the two actual starting profiles have distinct verdicts and no committed evidence',()=>{
 assert.equal(original.scope,originalScope());
 assert.equal(original.managementRestored&&original.baselineMatched,true);
 const expected=[
  ['CLEAN','CLEAN'],['REJECTED 01020066:3','SKIPPED'],
  ['REJECTED 01071c08:3','SKIPPED'],['REJECTED 01071146:3','SKIPPED'],
  ['CLEAN','REJECTED 01070295:3'],['CLEAN','REJECTED 01070295:3'],
  ['REJECTED 01071175:3','SKIPPED'],['REJECTED 01071175:3','SKIPPED'],
  ['STAGE','SKIPPED'],['STAGE','SKIPPED'],
  ['REJECTED 01071146:3','SKIPPED'],['REJECTED 01070734:3','SKIPPED']
 ];
 assert.deepEqual(original.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const [i,r] of original.results.entries()){
  assert.equal(r.status,'DISCARDED');
  assert.equal(r.validationOnly&&r.cleanup,true);
  assert.equal(r.productionApproved,false);
  assert.deepEqual(r.checks.map(c=>c.id),originalVectors(r.modules).map(row=>row[0]));
  assert.deepEqual(r.checks.map(c=>[c.forward,c.combined]),expected.slice(0,i?12:2));
 }
});
