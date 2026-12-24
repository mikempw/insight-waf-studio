import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {stacks} from './rc91-stacks.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
await prepareFull();
const catalog=Array.from({length:7},(_,i)=>selectCases('rc88-full-asm-'+i)).flat();
const inputs=stacks(catalog);

test('the connected suite pins every source and cannot take a user-supplied service or option',()=>{
 assert.equal(inputs.length,64);
 assert.ok(Object.isFrozen(inputs)&&inputs.every(Object.isFrozen));
 assert.equal(new Set(inputs.map(row=>row.sha256)).size,64);
 assert.equal(digest(JSON.stringify(inputs)),'495785acfb45a14ca032850f817123869e1dc45ac6cdc29c83039515d880bd0e');
 assert.throws(()=>stacks(catalog,{}));
 for(const index of [101,611,776]){
  const alternate=catalog[index].text+'ltm pool /Common/extra { }\n';
  assert.throws(()=>stacks(catalog.with(index,{index,text:alternate,sha256:digest(alternate)})));
 }
 for(const [j,row] of inputs.entries()){
  assert.equal(row.index,j);
  assert.equal(row.sha256,digest(row.text));
  assert.doesNotMatch(row.text,/\b(?:load(?!-balancing-mode)|save|submit|exec|password|secret|vcmp|ilx|provision)\b|ltm rule|[@;'"]|[\r\0]/i);
  assert.ok(!catalog.some(c=>c.sha256===row.sha256));
 }
});

test('all 32 object combinations bind to the same two-member HTTPS service',()=>{
 const seen=new Set();
 for(let i=0;i<inputs.length;i+=2){
  const {module,text}=inputs[i];
  const tokens=module.split('+');
  const virtuals=text.trimEnd().split('\n').filter(line=>line.startsWith('ltm virtual '));
  assert.equal(virtuals.length,1);
  const [vip]=virtuals;
  assert.match(vip,/^ltm virtual \/Common\/st91_service .* pool \/Common\/st91_pool /);
  assert.match(vip,/\/Common\/clientssl \{ context clientside \} \/Common\/st91_guard_tls \{ context serverside \}/);
  assert.match(text,/^ltm profile server-ssl \/Common\/st91_guard_tls \{ defaults-from \/Common\/serverssl \}$/m);
  assert.equal(text.match(/^ltm node /gm).length,2);
  assert.match(text,/^ltm pool \/Common\/st91_pool .*st91_a:8443 .*st91_b:8443 .*monitor \/Common\/https /m);
  const selected=['asm','apm','afm','gtm','net'].filter((_,n)=>(i/2)&(1<<n));
  assert.deepEqual(tokens,['ltm','tls',...selected]);
  seen.add(module);
  for(const [key,line,reference] of [
   ['asm','asm policy /Common/st91_guard ','policies { /Common/st91_enforce { } }'],
   ['apm','apm profile access /Common/st91_access ','/Common/st91_access { }'],
   ['afm','security firewall policy /Common/st91_edge ','fw-enforced-policy /Common/st91_edge'],
   ['net','net vlan /Common/st91_vlan ','vlans { /Common/st91_vlan } vlans-enabled']
  ]){
   assert.equal(text.includes(line),selected.includes(key));
   assert.equal(vip.includes(reference),selected.includes(key));
  }
  assert.equal(text.includes('asm enable policy /Common/st91_guard '),selected.includes('asm'));
  assert.equal(text.includes('access-policy /Common/st91_ap log-settings'),selected.includes('apm'));
  const address=vip.match(/destination \/Common\/([0-9.]+):443 /)[1];
  assert.equal(text.includes('fallback-ip '+address+' }'),selected.includes('gtm'));
  assert.equal(text.includes('pools { /Common/st91_dnspool { } }'),selected.includes('gtm'));
 }
 assert.equal(seen.size,32);
});

const targets={
 pool:['pool','UNRESOLVED'],asm:['guard','ASM_ACTION_REFERENCE'],
 apm:['ap','ACCESS_POLICY_REFERENCE'],afm:['edge','AFM_POLICY_REFERENCE']
};
test('every control changes one pool or policy reference and preserves all other objects',()=>{
 const counts={};
 for(let i=1;i<inputs.length;i+=2){
  const {module,text}=inputs[i],before=inputs[i-1];
  const [name,kind]=module.split('/missing-');
  assert.equal(name,before.module);
  assert.equal(text.split('/Common/st91_missing').length,2);
  assert.equal(text.replace('/Common/st91_missing','/Common/st91_'+targets[kind][0]),before.text);
  counts[kind]=(counts[kind]??0)+1;
 }
 assert.deepEqual(counts,{pool:17,asm:5,apm:5,afm:5});
});

function worker(name){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/'+name,'utf8'),ctx);
 return async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  return structuredClone(ctx.result);
 };
}

test('offline forecasts and strict findings remain separate on both modeled profiles',async t=>{
 const run=worker('offline-worker.js'),forecast=worker('rc88-native-worker.js');
 for(const profile of ['asm,ltm','apm,ltm']){
  const base=modeledBaseline(profile),stats={};
  for(const {module,text,sha256,index} of inputs){
   const job={base,change:text,target:'17.5.1.6'};
   const report=await run({...job,mode:1,network:'',strict:true});
   const prediction=await forecast(job);
   assert.equal(report.change_report.sha256.proposal,sha256);
   assert.equal(report.change_report.sha256.baseline,digest(base));
   assert.equal(report.native_verified,false);
   assert.equal(prediction.proposal,sha256);
   assert.equal(prediction.baseline,digest(base));
   assert.equal(prediction.strict,report.status);
   assert.equal(prediction.eligible,false);
   assert.equal(prediction.deploymentEnabled,false);
   assert.equal(prediction.nativeVerified,false);
   const result=prediction.result.prediction;
   const key=[index%2?'control':'reference',report.status,result].join('/');
   stats[key]=(stats[key]??0)+1;
   if(index%2===1){
    const reason=targets[module.split('/missing-')[1]][1];
    assert.ok(report.findings.some(f=>f.code===reason),module);
    assert.equal(report.rollback_gate.verified,false);
    assert.equal(report.change_report.decision,'BLOCK');
    assert.equal(result,'REJECTION_RISK');
   }else{
    assert.ok(['PASS','REVIEW'].includes(report.status));
    assert.ok(['MODELED_PASS','ACCEPTANCE_POSSIBLE'].includes(result));
    if(report.status==='REVIEW')assert.equal(report.rollback_gate.verified,false);
   }
  }
  t.diagnostic(profile+' '+JSON.stringify(stats));
 }
});
