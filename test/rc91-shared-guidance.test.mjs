import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {sharedGuidance} from '../public/verification.mjs';
import {buildPair} from '../public/rc91-pair-builder.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';

const raw=readFileSync(new URL('rc91-ve-shared.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const receipt=JSON.parse(raw);
const kinds=['security log profile','security dos profile','sys url-db url-category',
 'ltm profile analytics','ltm lsn-pool','pem policy','security anti-fraud profile',
 'apm url-filter','security firewall rule-list','security firewall policy',
 'gtm datacenter','gtm pool a','gtm wideip a','asm policy','apm profile access'];
const labels={OK:'list command succeeded',WARNING:'warning',UNEXPECTED:'unexpected argument or token'};
const model={TextEncoder,TextDecoder,atob,postMessage:r=>model.result=r};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),model);
async function review(profile,change=buildPair({first:'pem',second:'avr'}).proposal){
 const base=modeledBaseline(profile);
 await model.onmessage({data:{mode:1,base,change,network:'',target:receipt.version,strict:true}});
 const tx=structuredClone(model.result);
 const evidence=await recordedMerge(base,change,profile,receipt.version,tx);
 return {tx,evidence,profile,change};
}

test('the namespace display tracks fifteen fixed list observations and the four separate command examples',()=>{
 assert.equal(createHash('sha256').update(raw).digest('hex'),'a6609bb7973cad16f9eece94c34e10de8c0de8df66d5c0b42613770b646e4bdd');
 assert.deepEqual(receipt.profiles,['asm,ltm','apm,ltm']);
 assert.equal(receipt.status,'HOLD');
 assert.equal(receipt.validationOnly,true);
 assert.equal(receipt.unchanged,true);
 for(const key of ['rollbackVerified','serviceRecoveryVerified','deploymentEnabled'])assert.equal(receipt[key],false);
 // Presentation fixture only. Individual proposals do not contain all 15 kinds.
 const gaps=kinds.map((kind,i)=>({kind,line:i+1,object:kind+' /Common/example',source:'candidate',
  indexed_only:true,removed:false,codes:['OPAQUE']}));
 const findings=gaps.map(({object,source,line})=>({object,source,line,code:'OPAQUE',level:'REVIEW'}));
 const proposal='a'.repeat(64),baseline='b'.repeat(64);
 const tx={mode:'merge',strict:true,target_version:receipt.version,status:'REVIEW',native_verified:false,
  change_report:{decision:'BLOCK',sha256:{proposal,baseline}},rollback_gate:{verified:false},coverage:{gaps},findings};
 const evidence={match:true,blocked:true,comparison:{source:'RECORDED_VE',reason:'STRICT_REVIEW'},
  record:{version:receipt.version,build:receipt.build,modules:receipt.profiles[0],exact:true,template:false,
   conflict:false,native:'ACCEPTED',strict:'REVIEW',proposalSha256:proposal,baselineSha256:baseline}};
 const rows=sharedGuidance(tx,evidence,receipt.profiles[0]);
 assert.equal(rows.length,15);
 const [asm,apm]=receipt.reports;
 for(const [i,row] of rows.entries()){
  const id=kinds[i].replaceAll(' ','-');
  assert.equal(asm.namespaces[i][0],id);
  assert.equal(apm.namespaces[i][0],id);
  assert.equal(row.reads,'ASM + LTM · '+labels[asm.namespaces[i][1]]+' / APM + LTM · '+labels[apm.namespaces[i][1]]);
  assert.equal(row.object,gaps[i].object);
  assert.equal(row.line,i+1);
  if(i>=3&&i!==7)assert.equal(row.control,'');
 }
 const filter=JSON.parse(readFileSync(new URL('rc91-ve-filter.json',import.meta.url),'utf8'));
 assert.deepEqual(filter.profiles,receipt.profiles);
 assert.deepEqual(filter.reports.map(r=>r.namespaces[0]),receipt.reports.map(r=>r.namespaces[7]));
 assert.ok(filter.reports[0].rows.every(r=>r[1]==='UNCLASSIFIED'&&r[2]==='1:UNEXPECTED'));
 assert.deepEqual(filter.reports[1].rows.slice(0,8).map(r=>r[1]),Array(8).fill('ACCEPTED'));
 assert.match(rows[7].control,/APM \+ LTM validated the detached filters/);
 assert.match(rows[7].control,/ASM \+ LTM stopped at the first command/);
 assert.equal(receipt.perProfile,8);
 assert.deepEqual(asm.rows.slice(0,4).map(r=>r[1]),['ACCEPTED','ACCEPTED','ACCEPTED','MCPD_REJECTED']);
 assert.deepEqual(apm.rows.slice(0,4).map(r=>r.slice(1)),Array.from({length:4},()=>['UNCLASSIFIED','1:UNEXPECTED']));
 assert.deepEqual(asm.rows.slice(4),['category','category-inverse','review-category','review-category-inverse']
  .map(id=>[id,'ACCEPTED',null]));
 assert.deepEqual(apm.rows.slice(4),asm.rows.slice(4));
 assert.match(rows[0].control,/ASM \+ LTM accepted create and create with delete/);
 assert.match(rows[1].control,/accepted create, but MCPD rejected create with delete/);
 assert.ok(rows[1].control.includes(asm.rows[3][2]));
 for(const row of rows.slice(0,2))assert.match(row.control,/APM \+ LTM stopped both at the first command/);
 assert.match(rows[2].control,/Both VEs accepted create and create with delete for two example categories/);
});

test('exact paired merge guidance is display-only on both profiles and never survives edits or version drift',async()=>{
 for(const profile of receipt.profiles){
  const original=await review(profile);
  const {tx,evidence,change}=original;
  const before=structuredClone(original);
  const rows=sharedGuidance(tx,evidence,profile);
  assert.deepEqual(original,before);
  assert.equal(rows.length,2);
  assert.deepEqual(rows.map(r=>r.object).sort(),['ltm profile analytics /Common/rc91_avr','pem policy /Common/rc91_pem']);
  assert.equal(tx.change_report.decision,'BLOCK');
  assert.equal(tx.rollback_gate.verified,false);
  assert.equal(evidence.eligible,false);
  const edited=await review(profile,change+' ');
  assert.deepEqual(sharedGuidance(edited.tx,evidence,profile),[]);
  assert.deepEqual(sharedGuidance(edited.tx,edited.evidence,profile),[]);
  const other=receipt.profiles.find(m=>m!==profile);
  assert.deepEqual(sharedGuidance(tx,evidence,other),[]);
  for(const mutate of [
   o=>o.tx.target_version='17.5.1.5',o=>o.tx.mode='tmsh',o=>o.tx.strict=false,
   o=>o.tx.native_verified=true,o=>o.tx.change_report.sha256.baseline='0'.repeat(64),
   o=>o.tx.change_report.decision='REVIEW',o=>o.tx.rollback_gate.verified=true,
   o=>o.tx.findings=[],o=>o.tx.coverage.gaps.forEach(g=>g.removed=true),
   o=>o.tx.coverage.gaps.forEach(g=>g.indexed_only=false),o=>o.tx.coverage.gaps.forEach(g=>g.source='baseline'),
   o=>o.tx.coverage.gaps.forEach(g=>g.codes=['PARTIAL_MODEL']),
   o=>o.tx.coverage.gaps.forEach(g=>g.kind='pem'),
   o=>o.evidence.record.build='0.0.26',o=>o.evidence.record.version='17.5.1.5',
   o=>o.evidence.record.exact=false,o=>o.evidence.record.native='MCPD_REJECTED',
   o=>o.evidence.record.conflict=true,o=>o.evidence.record.template=true,
   o=>o.evidence.comparison.reason='NO_MATCH',o=>o.evidence.match=false,
   o=>o.evidence.record.modules=o.profile='asm,apm,ltm'
  ]){
   const o=structuredClone(original);
   mutate(o);
   assert.deepEqual(sharedGuidance(o.tx,o.evidence,o.profile),[],String(mutate));
  }
 }
});
