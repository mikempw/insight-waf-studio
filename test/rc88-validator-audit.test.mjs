import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import snapshot from '../public/qualification-data.mjs';
import audit from './rc88-validator-audit.json' with {type:'json'};
import parity from './rc88-ve-parity.json' with {type:'json'};
import {auditCase} from '../scripts/rc88-ve-parity.mjs';

const hash=b=>createHash('sha256').update(b).digest('hex');
const controls=['rc29-apm-controls #7','rc29-apm-controls #10','rc41-mixed #3','rc41-primary #2'];
const fixtures=snapshot.rows.filter(r=>r.status!=='INCONCLUSIVE'&&!r.sources.every(s=>s[0]==='VCMP'));
const ref=r=>r.sources[0][1];

test('validator audit accounts for distinct VE inputs, control templates and excluded observations',()=>{
 assert.equal(audit.scope,'VE');
 assert.equal(audit.version,'17.5.1.6');
 assert.equal(audit.build,'0.0.25');
 assert.equal(audit.offline,true);
 for(const k of ['freshDeviceEvidence','nativeVerified','deploymentEnabled'])assert.equal(audit[k],false);
 assert.equal(audit.engine,hash(readFileSync(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url))));
 assert.equal(audit.worker,snapshot.engine);
 assert.equal(audit.engine,parity.engine);
 assert.equal(audit.worker,parity.worker);
 assert.equal(audit.cases,1409);
 assert.equal(audit.invalidInverseBlocked,fixtures.length);
 assert.equal(audit.suppliedInverseRestored,parity.replayed);
 assert.deepEqual(audit.templates.map(c=>c.ref),controls);
 assert.ok(audit.templates.every(c=>c.template&&c.strict==='REVIEW'&&c.forward==='REVIEW'));
 assert.deepEqual(audit.excluded,[
  {ref:'ve-enabled #28',recorded:'INCONCLUSIVE',reason:'NO_REPLAY_INPUT'},
  {ref:'ve-verdicts #58',recorded:'ACCEPTED',reason:'HARDWARE_ONLY'}
 ]);
 assert.deepEqual(snapshot.rows.filter(r=>!fixtures.includes(r)).map(ref),audit.excluded.map(c=>c.ref));
 const check=(tally,rows)=>{
  const split=Object.fromEntries(['PASS','FAIL','REVIEW'].map(k=>[k,rows.filter(r=>r.verdict===k).length]));
  assert.deepEqual(tally,{cases:rows.length,strict:split,forward:split});
 };
 for(const [status,rows] of Object.entries(Object.groupBy(fixtures,r=>r.status))){
  check(audit.statuses[status],rows);
  check(audit.exactInputs[status],rows.filter(r=>!controls.includes(ref(r))));
 }
 check(audit.rejected,fixtures.filter(r=>r.status.endsWith('_REJECTED')));
 check(audit.warnings,fixtures.filter(r=>r.status.endsWith('_WARNING')));
 assert.deepEqual(audit.rejected.strict,{PASS:0,FAIL:138,REVIEW:199});
 assert.deepEqual(audit.warnings.strict,{PASS:0,FAIL:0,REVIEW:6});
 assert.deepEqual(audit.strict,{PASS:993,FAIL:138,REVIEW:278});
 assert.deepEqual(audit.forward,audit.strict);
});

test('all accepted holds preserve exact review reasons and stay distinct from explicit failures',()=>{
 const held=fixtures.filter(r=>r.status==='ACCEPTED'&&r.verdict==='REVIEW');
 assert.equal(held.length,parity.review);
 assert.deepEqual(audit.reviews,held.map(r=>({ref:ref(r),modules:r.modules,recorded:'ACCEPTED',
  template:controls.includes(ref(r)),forward:'REVIEW',strict:'REVIEW',action:r.reviewAction,
  findings:r.findings.map(f=>'REVIEW/'+f).sort()})));
 for(const [action,rows] of Object.entries(Object.groupBy(held,r=>r.reviewAction))){
  assert.equal(audit.acceptedReviewActions[action].strict.REVIEW,rows.length);
 }
 assert.equal(audit.findingsByDistinctCase['REVIEW/ROLLBACK_REQUIRED'],278);
 assert.equal(audit.findingsByDistinctCase['FAIL/ROLLBACK_REQUIRED'],138);
});

test('audit rejects unsafe status substitutions even with internally consistent strict results',()=>{
 const row={sources:[['LTM','synthetic']],status:'ACCEPTED',verdict:'PASS',rollback:1,findings:[]};
 const result={mode:'merge',strict:true,native_verified:false,status:'PASS',forward_status:'PASS',findings:[],
  generated_rollback:{matches_baseline:true},rollback_gate:{required:true,source:'generated',status:'VERIFIED',verified:true}};
 assert.equal(auditCase(row,result,false).strict,'PASS');
 for(const status of ['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED','MONITOR_WARNING','APM_LOG_WARNING','INCONCLUSIVE']){
  assert.throws(()=>auditCase({...row,status},result,false));
 }
 assert.throws(()=>auditCase(row,result,true));
 for(const patch of [{native_verified:true},{strict:false},{forward_status:'FAIL'},
  {generated_rollback:{matches_baseline:false}},{rollback_gate:{...result.rollback_gate,required:false}}]){
  assert.throws(()=>auditCase(row,{...result,...patch},false));
 }
});
