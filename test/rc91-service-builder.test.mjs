import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {stacks} from './rc91-stacks.mjs';
import {transportCases} from './rc91-transport.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {buildService} from '../public/rc91-service-builder.mjs';
import {serviceTemplates} from '../scripts/rc91-service-builder.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
await prepareFull();
const catalog=Array.from({length:7},(_,i)=>selectCases('rc88-full-asm-'+i)).flat();
const pinned=stacks(catalog);
const transported=transportCases(catalog).filter(row=>row.module.startsWith('ltm+tls'));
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

test('all 32 transport comparisons match both pinned proposals on each modeled baseline',()=>{
 assert.equal(transported.length,64);
 const seen=new Set();
 for(const profile of ['asm,ltm','apm,ltm'])for(const row of transported){
  const [service,transport]=row.module.split('/');
  const options={...selection(service),profile,transport};
  const draft=buildService(options);
  assert.equal(draft.label,row.module);
  assert.equal(draft.proposal,row.text);
  assert.equal(digest(draft.proposal),row.sha256);
  assert.equal(draft.baseline,modeledBaseline(profile));
  assert.equal(draft.customized,false);
  assert.equal(draft.target,transport==='udp'?'protocol':null);
  assert.equal(draft.nativeVerified,false);
  assert.equal(draft.deploymentEnabled,false);
  assert.equal(draft.rollbackVerified,false);
  assert.ok(!Object.hasOwn(draft,'verdict'));
  seen.add(profile+'/'+row.sha256);
  if(transport==='udp'){
   assert.match(draft.remedy,/ip-protocol to tcp/);
   for(const prefix of ['flow91','st91','udp','ip-protocol','test-west']){
    const udp=buildService({...options,prefix});
    const tcp=buildService({...options,prefix,transport:'tcp'});
    assert.equal(udp.proposal,row.text.replaceAll('/Common/flow91_','/Common/'+prefix+'_'));
    assert.equal(udp.proposal.replace(':443 ip-protocol udp ',':443 ip-protocol tcp '),tcp.proposal);
    assert.equal(tcp.proposal,buildService({...options,prefix,transport:null}).proposal);
    assert.equal(tcp.customized,prefix!=='flow91');
    assert.equal(tcp.remedy,'');
   }
  }
 }
 assert.equal(seen.size,128);
});

test('transport comparisons prohibit simultaneous missing references and unknown protocols',()=>{
 for(const transport of ['tcp','udp']){
  for(const row of pinned.filter(r=>r.module.includes('/missing-'))){
   assert.throws(()=>buildService({...selection(row.module),transport}),/missing dependency/);
  }
 }
 for(const transport of [false,true,'TCP','UDP','',undefined,['udp'],'udp\n','sctp','__proto__']){
  assert.throws(()=>buildService({transport}),/TCP or UDP/);
 }
 assert.equal(buildService().proposal,buildService({transport:null,prefix:'st91'}).proposal);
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

test('every selectable service reference fault has a matching one-link repair',()=>{
 const cases=selectCases('rc88-full-asm-links');
 for(const {module,text} of cases){
  const [label,key]=module.split('/');
  const selected=selection(label);
  for(const profile of ['asm,ltm','apm,ltm']){
   const options={...selected,profile};
   const link=key==='forward'?null:key;
   const draft=buildService({...options,missing:!!link,link});
   assert.equal(draft.proposal,text);
   assert.equal(draft.target,link);
   assert.equal(draft.baseline,modeledBaseline(profile));
   assert.equal(draft.nativeVerified,false);
   if(!link)continue;
   for(const prefix of ['st91','west-1','gap']){
    const edited=buildService({...options,missing:true,link,prefix});
    const [gap,original]=edited.remedy.match(/\/Common\/[\w-]+/g);
    assert.equal(gap,'/Common/'+prefix+'_gap');
    assert.equal(edited.proposal.split(gap).length,2);
    assert.equal(edited.proposal.replace(gap,original),buildService({...options,prefix}).proposal);
    assert.equal(edited.customized,prefix!=='st91');
   }
  }
 }
});

test('all linked profile comparisons reproduce the frozen declarations and preserve other settings',()=>{
 const cases=selectCases('rc88-full-asm-contexts').filter(r=>r.module.startsWith('ltm+tls'));
 assert.equal(cases.length,224);
 for(const {module,text} of cases){
  const [label,context]=module.split('/');
  for(const profile of ['asm,ltm','apm,ltm']){
   const options={...selection(label),profile,context};
   const draft=buildService(options);
   assert.equal(draft.proposal,text);
   assert.equal(draft.label,module);
   assert.equal(draft.customized,false);
   assert.equal(draft.baseline,modeledBaseline(profile));
   assert.equal(draft.deploymentEnabled,false);
   assert.equal(draft.nativeVerified,false);
   assert.equal(draft.rollbackVerified,false);
   assert.equal(buildService({...options,prefix:'customer'}).proposal,text.replaceAll('/Common/ctx91_','/Common/customer_'));
   const target=['forward','web-http'].includes(context)?null:context;
   assert.equal(draft.target,target);
   assert.equal(!!draft.remedy,!!target);
   if(target){
    const fixed=target==='web-no-http'?'web-http':'forward';
    const restored=target==='web-no-http'?text.replace('/Common/tcp { }','/Common/tcp { } /Common/http { }'):
     text.replace('/Common/'+context.split('-')[0]+' { context '+context.split('-')[1]+' }',
      '/Common/'+context.split('-')[0]+' { }');
    assert.equal(restored,buildService({...options,context:fixed}).proposal);
   }
  }
 }
});

test('cannot mix comparison modes or select unavailable dependencies',()=>{
 for(const input of [{link:'vlan'},{link:'vlan',missing:true},{link:'constructor',missing:true},
  {link:'dns-pool',missing:true},{link:['monitor'],missing:true},{context:'udp-serverside'},
  {context:'web-http',transport:'tcp'},{context:'forward',missing:true},{context:undefined},
  {context:'web-no-http',missing:true,link:'monitor'}])assert.throws(()=>buildService(input));
});
