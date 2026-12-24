import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {stacks} from './rc91-stacks.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {buildService} from '../public/rc91-service-builder.mjs';
import {serviceTemplates} from '../scripts/rc91-service-builder.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
await prepareFull();
const pinned=stacks(Array.from({length:7},(_,i)=>selectCases('rc88-full-asm-'+i)).flat());
function selection(module){
 const [label,target]=module.split('/missing-'),keys=label.split('+');
 return {asm:keys.includes('asm'),apm:keys.includes('apm'),afm:keys.includes('afm'),
  dns:keys.includes('gtm'),net:keys.includes('net'),missing:!!target};
}

test('all 64 service drafts and paired baselines match the pinned synthetic inputs',async()=>{
 assert.equal(await serviceTemplates(),readFileSync('public/rc91-service-templates.mjs','utf8').replaceAll('\r\n','\n'));
 assert.equal(buildService().label,'ltm+tls+asm');
 assert.equal(buildService({asm:false}).label,'ltm+tls');
 for(const profile of ['asm,ltm','apm,ltm'])for(const {module,text,sha256} of pinned){
  const draft=buildService({...selection(module),profile});
  const [label,target]=module.split('/missing-');
  assert.equal(draft.label,label);
  assert.equal(draft.target,target??null);
  assert.equal(draft.proposal,text);
  assert.equal(digest(draft.proposal),sha256);
  assert.equal(draft.baseline,modeledBaseline(profile));
  assert.equal(draft.profile,profile);
  assert.equal(draft.customized,false);
  assert.ok(Object.isFrozen(draft));
  for(const flag of ['deploymentEnabled','rollbackVerified','nativeVerified'])assert.equal(draft[flag],false);
  assert.ok(!Object.hasOwn(draft,'verdict'));
 }
});

test('renamed services preserve every connection and single-link remedy, including name collisions',()=>{
 for(const prefix of ['north-West_2','missing','st91_A','a'.repeat(40)]){
  for(const {module,text,index} of pinned){
   const options={...selection(module),prefix};
   const draft=buildService(options);
   assert.equal(draft.customized,true);
   assert.equal(draft.proposal,text.replaceAll('/Common/st91_','/Common/'+prefix+'_'));
   assert.doesNotMatch(draft.proposal,/password|credential|secret|\bvcmp\b/i);
   if(!draft.target){
    assert.equal(draft.remedy,'');
    assert.ok(!draft.proposal.includes('/Common/'+prefix+'_missing'));
    continue;
   }
   const corrected=buildService({...options,missing:false});
   const original=pinned[index-1].text.replaceAll('/Common/st91_','/Common/'+prefix+'_');
   assert.equal(corrected.proposal,original);
   const paths=draft.remedy.match(/\/Common\/[\w-]+/g);
   assert.equal(paths.length,2);
   assert.equal(paths[0],'/Common/'+prefix+'_missing');
   assert.equal(draft.proposal.split(paths[0]).length,2);
   assert.equal(draft.proposal.replace(...paths),corrected.proposal);
   assert.equal(corrected.profile,draft.profile);
  }
 }
});

test('service drafts reject extra parameters, malformed names and unsupported profiles',()=>{
 for(const options of [null,[],{asm:1},{apm:''},{afm:null},{dns:'false'},{net:undefined},{missing:[]},
  {command:'show'},{vip:'192.0.2.1'},{baseline:'new'},{[Symbol('prefix')]:true},
  {profile:'apm'},{profile:'asm,ltm,afm'},{profile:['asm,ltm']},{profile:'__proto__'}]){
  assert.throws(()=>buildService(options));
 }
 for(const prefix of [null,123,'','0bad','a'.repeat(41),'x/y','a\n','a;b','x$','@','../bad','a b','a{b}']){
  assert.throws(()=>buildService({prefix}));
 }
});

test('renamed services and controls reach the packaged verifier with distinct input hashes and no native authority',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const seen=new Set();
 for(const profile of ['asm,ltm','apm,ltm'])for(const {module,sha256} of pinned){
  const {proposal:change,baseline:base,target}=buildService({...selection(module),profile,prefix:'west'});
  ctx.result=null;
  await ctx.onmessage({data:{mode:1,base,change,strict:true,target:'17.5.1.6',network:''}});
  const tx=ctx.result;
  assert.equal(tx.native_verified,false);
  const input=tx.change_report.sha256;
  assert.notEqual(input.proposal,sha256);
  assert.equal(input.proposal,digest(change));
  assert.equal(input.baseline,digest(base));
  seen.add(input.baseline+'/'+input.proposal);
  if(target){
   assert.equal(tx.rollback_gate.verified,false);
   assert.equal(tx.change_report.decision,'BLOCK');
   assert.ok(tx.findings.some(f=>['UNRESOLVED','ASM_ACTION_REFERENCE','ACCESS_POLICY_REFERENCE',
    'AFM_POLICY_REFERENCE'].includes(f.code)));
  }
 }
 assert.equal(seen.size,128);
});
