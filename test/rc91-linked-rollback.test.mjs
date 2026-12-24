import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';

await prepareFull();
const stacks=selectCases('rc88-full-asm-stacks');
const sha=s=>createHash('sha256').update(s).digest('hex');
assert.equal(sha(stacks[58].text),'96933ec2c9d87e10457baff344303fc0b7f627c41f60a25eeaedd8a3fa79a429');

// Independent teardown for stack 58. Every permutation removes the same objects.
// A dangling reference at any step must block even if later deletes would hide it.
const objects={
 service:'ltm virtual /Common/st91_service',
 tls:'ltm profile server-ssl /Common/st91_guard_tls',
 vlan:'net vlan /Common/st91_vlan',
 pool:'ltm pool /Common/st91_pool',
 b:'ltm node /Common/st91_b',
 a:'ltm node /Common/st91_a',
 wideip:'gtm wideip a /Common/qa.example.invalid',
 dnspool:'gtm pool a /Common/st91_dnspool',
 enforce:'ltm policy /Common/st91_enforce',
 guard:'asm policy /Common/st91_guard',
 edge:'security firewall policy /Common/st91_edge'
};
function undo(...first){
 const order=[...first,...Object.keys(objects).filter(k=>!first.includes(k))];
 assert.deepEqual(order.toSorted(),Object.keys(objects).toSorted());
 return order.map(k=>'delete '+objects[k]+'\n').join('');
}

const ctx={TextEncoder,TextDecoder,atob,postMessage:tx=>{ctx.result=tx;}};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
const full='asm,afm,gtm,ltm';
async function replay(script,modules=full,{text:change,sha256:proposal}=stacks[58]){
 const base=modeledBaseline(modules);
 ctx.result=undefined;
 await ctx.onmessage({data:{mode:script?9:1,strict:true,base,change,network:'',
  target:'17.5.1.6'+(script?'\n'+script:'')}});
 const tx=structuredClone(ctx.result);
 assert.equal(tx.strict,true);
 assert.equal(tx.native_verified,false);
 if(script){
  assert.equal(tx.rollback_gate.source,'supplied');
  assert.equal(tx.rollback_gate.required,true);
  assert.deepEqual(tx.change_report.sha256,{baseline:sha(base),network:null,proposal,rollback:sha(script)});
 }
 return tx;
}

test('stack 58 accepts generated and independently ordered inverses on synthetic nominal profiles',async()=>{
 for(const modules of [full,full+',apm']){
  const generated=(await replay(null,modules)).generated_rollback;
  assert.equal(generated.status,'PASS');
  assert.equal(generated.native_verified,false);
  assert.deepEqual(generated.script.trim().split('\n').sort(),undo().trim().split('\n').sort());
  for(const script of [generated.script,undo(),undo('wideip','dnspool','service','pool','a','b')]){
   const tx=await replay(script,modules),manual=tx.manual_rollback;
   assert.equal(tx.status,'PASS');
   assert.equal(tx.change_report.decision,'REVIEW');
   assert.equal(tx.rollback_gate.verified,true);
   assert.equal(manual.status,'PASS');
   assert.equal(manual.matches_baseline,true);
   assert.deepEqual(manual.residual_objects,[]);
   assert.deepEqual(manual.steps.map(s=>s.status),Array(Object.keys(objects).length).fill('STAGED'));
  }
 }
});

for(const first of [['a'],['b'],['tls'],['vlan'],['pool'],['edge'],['enforce'],['guard'],['service','a']]){
 test('stack 58 blocks premature deletion of '+objects[first.at(-1)]+' at step '+first.length,async()=>{
  const tx=await replay(undo(...first)),manual=tx.manual_rollback;
  const object=objects[first.at(-1)],line=first.length;
  assert.equal(tx.forward_status,'PASS');
  assert.equal(tx.status,'FAIL');
  assert.equal(tx.change_report.decision,'BLOCK');
  assert.equal(tx.rollback_gate.verified,false);
  assert.equal(manual.status,'FAIL');
  assert.equal(manual.matches_baseline,false);
  assert.ok(manual.residual_objects.includes(object));
  assert.ok(tx.findings.some(f=>f.code==='TRANSACTION'&&f.source==='rollback'&&f.line===line&&f.object===object));
  assert.equal(manual.steps[line-1].object,object);
  assert.deepEqual(manual.steps.map(s=>s.status),Object.keys(objects).map((_,i)=>
   i<line-1?'STAGED':i===line-1?'FAILED':'SKIPPED'));
 });
}

test('stack 58 cannot verify GTM pool deletion before its wide IP or carry a result into partial profiles',async()=>{
 for(const [script,modules] of [[undo('dnspool'),full],[undo(),'asm,ltm'],[undo(),'apm,ltm']]){
  const tx=await replay(script,modules);
  assert.equal(tx.change_report.decision,'BLOCK');
  assert.equal(tx.rollback_gate.verified,false);
  assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
  if(modules!==full)assert.ok(tx.findings.some(f=>f.code==='DNS_SCOPE'));
 }
});

test('all 32 linked service masks keep premature deletions and unsupported access profiles blocked',async()=>{
 const counts={withheld:0,valid:0,blocked:0};
 const modules=full+',apm';
 for(const row of stacks.filter(r=>r.index%2===0)){
  const original=await replay(null,modules,row);
  const script=original.generated_rollback?.script;
  if(row.module.split('+').includes('apm')){
   assert.ok(original.findings.some(f=>f.code==='ACCESS_PROFILE_REVIEW'));
   assert.equal(original.rollback_gate.verified,false);
   assert.ok(!script);
   counts.withheld++;
   continue;
  }
  assert.equal(original.generated_rollback.status,'PASS');
  const commands=script.trim().split('\n');
  assert.equal(new Set(commands).size,commands.length);
  for(const first of commands){
   const supplied=[first,...commands.filter(c=>c!==first)].join('\n')+'\n';
   const tx=await replay(supplied,modules,row);
   // Only the virtual server and the Wide IP have no consumers in these stacks.
   const valid=first==='delete '+objects.service||first==='delete '+objects.wideip;
   const label=row.index+' / '+first;
   assert.equal(tx.forward_status,'PASS',label);
   assert.equal(tx.rollback_gate.verified,valid,label);
   if(valid){
    assert.equal(tx.status,'PASS',label);
    assert.equal(tx.manual_rollback.matches_baseline,true,label);
    counts.valid++;
   }else{
    assert.equal(tx.change_report.decision,'BLOCK',label);
    if(first!=='delete '+objects.dnspool)assert.equal(tx.status,'FAIL',label);
    counts.blocked++;
   }
  }
 }
 assert.deepEqual(counts,{withheld:16,valid:24,blocked:104});
});
