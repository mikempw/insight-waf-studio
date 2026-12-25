// Rehearse the newly modeled passes against the frozen paired captures.
// No credential templates or live device operations are allowed here.
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {acceptedUndo,checkAccepted,readReceipt,start} from '../scripts/rc91-review-baseline.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

test('every newly accepted profile has an exact replay and rejects every omitted removal',async t=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 await prepareFull();
 const forward={TextEncoder,TextDecoder,atob,postMessage:r=>forward.result=r};
 runInNewContext(readFileSync('public/rc88-native-worker.js','utf8'),forward);
 const unique=new Set();
 let restored=0,omissions=0;
 const risk={},unserved=new Set();
 let unavailable=0;
 for(const {part} of start.results){
  if(!Object.hasOwn(acceptedUndo,part))continue;
  const entries=selectCases('rc88-full-asm-'+part);
  for(const [key,[proposal,,mask]] of Object.entries(acceptedUndo[part])){
   const index=Number(key),{text:change,sha256}=entries[index];
   assert.equal(proposal,sha256);
   assert.ok(!change.includes('@EPHEMERAL@'));
   assert.ok(!unique.has(proposal));
   unique.add(proposal);
   for(const [p,modules] of start.profiles.entries()){
    if(!(mask&(1<<p)))continue;
    const base=modeledBaseline(modules),version='17.5.1.6';
    const run=async undo=>{
     ctx.result=null;
     await ctx.onmessage({data:{mode:undo===undefined?1:9,strict:true,network:'',base,change,
      target:undo===undefined?version:version+'\n'+undo}});
     return structuredClone(ctx.result);
    };
    const tx=await run();
    checkAccepted(part,index,p,tx);
    const label=part+' #'+index+' '+modules;
    assert.ok(await boundMergeRecovery(tx,base,change),label);
    const record=await recordedMerge(base,change,modules,version,tx);
    assert.ok(!record.eligible&&!record.comparison.nativeVerified,label);
    if(part==='accessprobe'){
     // Holdouts remain absent from the editor index. Check the separate
     // paired capture without turning a prediction into a receipt.
     assert.equal(record.match,false,label);
     assert.equal(record.record,undefined,label);
     for(const peer of readReceipt(part).reports)assert.deepEqual(peer[index],[0,'ACCEPTED'],label);
    }else assert.equal(record.match,true,label);
    const {decision,factors}=tx.change_report;
    risk[decision]=(risk[decision]??0)+1;
    const missingAsm=modules==='apm,ltm'&&/^asm policy /m.test(change);
    const guard=factors.filter(f=>f.code==='ASM_PROVISIONING');
    assert.equal(guard.length,missingAsm?1:0,label);
    if(missingAsm){
     unavailable++;
     assert.equal(guard[0].points,80,label);
     assert.equal(decision,'BLOCK',label);
     assert.equal(record.blocked,true,label);
    }
    // Preserve every earlier hazard assertion independently of provisioning.
    const codes=factors.filter(f=>f.code!=='ASM_PROVISIONING').map(f=>f.code);
    if(['adminflags','statuswords'].includes(part)){
     assert.equal(decision,'BLOCK');
     assert.equal(codes[0],'RUNTIME_STATUS');
    }else if(['iroutes','iroutecustom'].includes(part)&&decision==='BLOCK'&&!['DUPLICATE_REF','FASTL4_CONFLICT'].includes(codes[0])){
     const key=!change.includes('rules {')?'IRULE_DETACHED':
       /\/Common\/(udp|fastL4) \{/.test(change)?'IRULE_TRANSPORT':'IRULE_FALLBACK';
     assert.deepEqual(codes,[key,'SINGLE_BACKEND','UNTESTED']);
    }else if(['LISTENER_MASK','POOL_ADDRESS_FAMILY','SELF_SERVICE_SCOPE','UNRESOLVED',
      'UDP_CLIENTSSL_REVIEW','UDP_SERVERSSL_REVIEW','UDP_HTTP_REVIEW','FASTL4_CONFLICT',
      'DNS_SCOPE','POLICY_URI_HOST','POLICY_MULTIPLE_FORWARD','POLICY_ACTION_INDEX','POLICY_CONDITION_INDEX',
      'PERSIST_AMBIGUOUS_TYPE','DUPLICATE_REF','HTTP_OPTIONS_PARENT','HTTP_OPTIONS_PROXY','HTTP_OPTIONS_TRANSPORT',
      'REFERENCE_PATH','ACCESS_PROFILE_REVIEW','APM_PAIR','POLICY_METHOD_CASE','POLICY_STRATEGY','WAF_ORDER','WAF_COVERAGE',
      'WAF_ATTACHMENT_SCOPE','WAF_CONFLICT','ASM_TRANSPARENT',
      'URL_FILTER_UNTESTED','URL_CATEGORY_UNTESTED','PERSIST_DEFAULT','PERSIST_DUPLICATE_COOKIE'].includes(codes[0])||
      codes[0]==='LISTENER_OVERLAP'&&factors[0].points===80){
     assert.equal(decision,'BLOCK',label);
     assert.equal(factors[0].points,80,label);
     if(['APM_PAIR','ACCESS_PROFILE_REVIEW','URL_FILTER_UNTESTED','URL_CATEGORY_UNTESTED'].includes(codes[0]))assert.equal(modules,'apm,ltm',label);
     if(/^(WAF_|ASM_)/.test(codes[0]))assert.equal(modules,'asm,ltm',label);
     if(part==='iroutes'){
      const expected=change.includes('/Common/fastL4 ')?'FASTL4_CONFLICT':'DUPLICATE_REF';
      assert.deepEqual(codes,[expected,'SINGLE_BACKEND','UNTESTED'],label);
     }
     assert.equal(record.blocked,true,label);
     forward.result=null;
     await forward.onmessage({data:{base,change,target:version}});
     const binding=bindForward(tx,forward.result);
     assert.equal(binding?.blocked,true,label);
     assert.equal(binding.eligible,false,label);
     assert.equal(binding.deploymentEnabled,false,label);
    }else if(['selection','cadence'].includes(part)){
     assert.equal(decision,'REVIEW');
     assert.equal(codes[0],part==='selection'?'LISTENER_OVERLAP':'MONITOR_CADENCE');
    }else if(['ASM_ASSOCIATION','ASM_DISABLED','POLICY_DRAFT','POLICY_SHADOW','POLICY_ORDINAL',
       'POLICY_SELECT','VERSION_SNI_GATEWAY','SNI_DETACHED','SNI_DUPLICATE_NAME'].includes(codes[0])){
     assert.equal(decision,'BLOCK',label);
     if(codes[0].startsWith('ASM_'))assert.equal(modules,'asm,ltm');
     assert.equal(factors[0].points,80);
     assert.equal(record.blocked,true,label);
     forward.result=null;
     await forward.onmessage({data:{base,change,target:version}});
     const binding=bindForward(tx,forward.result);
     assert.equal(binding?.blocked,true,label);
     assert.equal(binding.eligible,false,label);
     assert.equal(binding.deploymentEnabled,false,label);
    }else if(['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE',
       'PERSIST_MASK_SCOPE','PERSIST_TIMEOUT_SCOPE','COOKIE_NAME','COOKIE_NAME_SCOPE','COOKIE_HASH_SCOPE',
       'SNAT','SNAT_MODE_REVIEW','SNAT_FAMILY','SNAT_DUPLICATE_REVIEW','SNAT_DISABLED'].includes(codes[0])){
     assert.equal(decision,'BLOCK',label);
     assert.deepEqual(codes,[codes[0],'UNTESTED']);
     assert.equal(record.blocked,true,label);
     forward.result=null;
     await forward.onmessage({data:{base,change,target:version}});
     const binding=bindForward(tx,forward.result);
     assert.equal(binding?.prediction,'MODELED_PASS',label);
     assert.equal(binding.blocked,true,label);
     assert.equal(binding.eligible,false,label);
     assert.equal(binding.deploymentEnabled,false,label);
     const missing=structuredClone(tx);
     delete missing.change_report.decision;
     assert.notEqual(bindForward(missing,forward.result)?.blocked,false,label);
    }else if(decision==='BLOCK'&&(!missingAsm||codes.includes('NO_BACKEND'))){
     assert.deepEqual(codes,['NO_BACKEND','UNTESTED']);
     unserved.add(proposal);
    }
    const script=tx.generated_rollback.script;
    const check=await run(script);
    assert.equal(check.status,'PASS',label);
    assert.equal(check.manual_rollback.matches_baseline,true,label);
    assert.equal(check.rollback_gate.verified,true,label);
    assert.equal(check.native_verified,false);
    restored++;
    const steps=script.trimEnd().split('\n');
    for(const [i,line] of steps.entries()){
     assert.match(line,/^delete /);
     const missing=await run(steps.filter((_,j)=>i!==j).join('\n')+'\n');
     assert.notEqual(missing.status,'PASS',label+' missing '+i);
     assert.notEqual(missing.rollback_gate?.verified,true,label);
     omissions++;
    }
    assert.ok(!await boundMergeRecovery(tx,base,change+' '));
    tx.generated_rollback.script+=' ';
    assert.throws(()=>checkAccepted(part,index,p,tx),assert.AssertionError);
    assert.ok(!await boundMergeRecovery(tx,base,change));
   }
  }
 }
 t.diagnostic(JSON.stringify({proposals:unique.size,restored,omissions}));
 assert.equal(unavailable,61);
 assert.deepEqual(risk,{BLOCK:927,REVIEW:265,READY_FOR_REVIEW:147});
 assert.equal(unserved.size,35);
 assert.deepEqual([unique.size,restored,omissions],[830,1339,7116]);
});
