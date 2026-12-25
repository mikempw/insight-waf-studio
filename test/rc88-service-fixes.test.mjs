import assert from 'node:assert/strict';
import test from 'node:test';
import {serviceFixAudit} from '../scripts/rc88-service-fixes.mjs';
import {generateServiceFix,serviceFixes,suggestServiceFix} from '../public/rc88-service-fixes.mjs';

test('all 47 accepted warnings have a separately accepted correction with verified model recovery at every object boundary',async()=>{
 const result=await serviceFixAudit();
 assert.equal(result.cliCompared,process.platform==='linux'&&process.arch==='x64');
 assert.deepEqual([result.historicalPairs,result.distinctAlternatives,result.sameProfileRepeat],[47,22,31]);
 assert.deepEqual([result.correctedPrefixes,result.customizedPrefixes],[228,228]);
 assert.equal(result.status,'HOLD');
 for(const flag of ['freshDeviceEvidence','originalRollbackVerified','liveRestorationVerified','serviceVerified','deploymentEnabled'])
  assert.equal(result[flag],false);
 assert.equal(new Set(result.results.map(r=>r.original)).size,47);
 assert.deepEqual(Object.fromEntries(Object.entries(Object.groupBy(result.results,r=>r.operationalRisk??'held'))
  .map(([key,rows])=>[key,rows.length])),
  {MONITOR_ZERO:2,POOL_PRIORITY_CAPACITY:9,RATE_MASK_SCOPE:18,ASM_ASSOCIATION:1,ASM_DISABLED:1,held:16});
 assert.deepEqual(Object.fromEntries(Object.entries(Object.groupBy(result.results,r=>r.task)).map(([key,rows])=>[key,rows.length])),
  {'ltm/Pool monitor':2,'ltm/Create pool':9,'ltm/Create virtual server':18,'asm/Policy attachment':18});
});

test('object names and addresses are propagated once across definitions, members, rules, policies and listeners',()=>{
 assert.ok(Object.isFrozen(serviceFixes));
 for(const row of serviceFixes){
  assert.ok(Object.isFrozen(row));
  const original=generateServiceFix(row.index);
  assert.equal(original.customized,false);
  assert.deepEqual(suggestServiceFix(original.original),original);
  const custom=generateServiceFix(row.index,{prefix:'qa_Lab-02',first:'198.51.100.91',second:'192.0.2.81',vip:'192.0.2.82'});
  assert.equal(custom.customized,true);
  assert.ok(custom.requiresVerification&&!custom.deploymentEnabled);
  assert.equal(custom.original.replace(custom.before,()=>custom.after),custom.corrected);
  assert.match(custom.corrected,/ltm node \/Common\/qa_Lab-02_a \{ address 198\.51\.100\.91 \}/);
  assert.match(custom.corrected,/ltm node \/Common\/qa_Lab-02_b \{ address 192\.0\.2\.81 \}/);
  assert.match(custom.corrected,/destination \/Common\/192\.0\.2\.82:/);
  assert.deepEqual(suggestServiceFix(custom.original),custom);
  assert.equal(suggestServiceFix(custom.corrected),null);
  assert.equal(suggestServiceFix(custom.original.replace('qa_Lab-02_a','another_a')),null);
  assert.equal(suggestServiceFix(custom.original.replace('8443','8444')),null);
  assert.equal(suggestServiceFix(custom.original+'ltm node /Common/extra { address 192.0.2.99 }\n'),null);
  if(custom.task==='asm/Policy attachment'){
   assert.ok(custom.corrected.includes('asm enable policy /Common/qa_Lab-02_'));
   assert.ok(custom.corrected.includes('qa_Lab-02_default'));
   if(custom.corrected.includes('blocking-mode disabled'))assert.match(custom.reason,/Blocking remains disabled/);
  }
 }
});

test('invalid addresses, extra options, mixed proposals or unsupported indices cannot produce a suggested service',()=>{
 for(const options of [null,[],{first:'001.1.1.1'},{vip:'10.0.1.256'},{second:'192.0.2.81'},
  {first:1234},{second:'::1'},{vip:'10.0.0.1%20'},{prefix:'a\n'},{prefix:'a'.repeat(41)},
  {prefix:'qa } ltm node {'},{prefix:'/Other/name'},{unknown:'insert'},{prefix:null}]){
  assert.throws(()=>generateServiceFix(1,options));
 }
 for(const key of [-1,0,'1',NaN,Infinity,null,{},69])assert.throws(()=>generateServiceFix(key));
 for(const bad of [null,{},'',[], 'x'.repeat(8193),generateServiceFix(1).original.repeat(2),
    generateServiceFix(2).original.replaceAll('192.0.2.81','192.0.2.82')])assert.equal(suggestServiceFix(bad),null);
});
