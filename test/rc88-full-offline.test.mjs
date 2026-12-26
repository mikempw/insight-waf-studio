import {checkStrict} from '../scripts/rc91-matrix-index.mjs';
import {start,readReceipt,refusalCodes,inverseProof} from '../scripts/rc91-review-baseline.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {limits} from './rc91-limit-history.mjs';
// Node 24 on Linux x86-64 (including WSL) checks the complete native result
// against WASM. On other hosts still run the browser and archive assertions.
import test from 'node:test';
import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import {runInNewContext} from 'node:vm';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {refresh,replayBase} from './rc30-coverage.mjs';
import index from '../public/rc88-mcpd-index.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const version='17.5.1.6',build='0.0.25';
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const native=process.platform==='linux'&&process.arch==='x64';
const binary=readFileSync(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url));
const worker=readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
const profiles=[
 ['asm,ltm',[770,143,440],'565c57de22dd4c19a53f146baca11d957f562583b9535c8d93a134287e38b4af',
  '29e5fff853ef13297dff9fb9140ce31ab769c493170c7f091e40f165e32a41f8',
  'e4ebfa551ae5fab84a0b0cf9a115364b531be4eadf310571539de64c8b4688d9'],
 ['apm,ltm',[787,143,423],'fed05421c7ac0616cf37a5e618b7b7b614a9c9279d8867d959e6c8d12649909f',
  'cc069bfd83d33863a7413c43a0ae1cd2bcf79502c7d1e0772d0442a859b7e88b',
  '9d516a16c4dae216e9dc9aa89b33fd2697714ef097d4dc657f57d252c7ab1f89']
];
// These two declarations now fail under both modeled baselines. Only ASM has
// archived observations for them. Keep the previous status pins independently.
const strengthened=new Map([
 ['2f8ea9141bf630c7c60606850b2d74e1171fff2b7b8ccb2d9bd9b251d7281c66',
  ['ADDRESS_CONFLICT','0107003b',[]]],
 ['e281330a328b2394b5187a3de9b5e8dc5badb3efe3d879f17243d750cd426938',
  ['TCP_UDP_PROFILE','01070096',['COOKIE_HTTP']]]
]);

// Later paired observations confirm 01070734 on both profiles. The original
// single-appliance archive contains these four inputs only on ASM.
const transport=new Map([
 ['27e214c17f0a7224d6a2534366b7398082ff5ba87791f3a15a3cf381f7664149','HTTP2_TLS_COMPATIBILITY'],
 ['bc2c72d5ca2dae38f913f65970cf2c68f223bc0a21070ad281e056bc83d39fd3','FASTL4_CONFLICT'],
 ['f564934714f541739309ce59d253b0836209f8d99ba907bcc8b380b2d567aa17','HTTP2_TLS_COMPATIBILITY'],
 ['505cd37abc17864da9f999754e7b006bd2ac4a5dd8cacd227d83e09062eca440','HTTP2_TLS_COMPATIBILITY']
]);
// Bind each stricter dependency outcome to the pinned input order and
// both pinned VE receipts. Ordinals are local to the corresponding part.
const closure=new Map([
 ['asm,ltm',[[770,154,429],'80d6dbd76a31ac287983f3e0bf0e5580ffd7ca21d25199602d505580634b220f']],
 ['apm,ltm',[[787,154,412],'fc8bdb34ef58149251417d8ed7746179716e1b7a6f4cb3a42b221936ac01df6c']]
]);
// Per profile pin all statuses, plus the ordered subset that changed since
// the first closure. Each subset includes both receipts, failing and complete
// finding codes (including duplicates), and the original archive row if any.
const linked=new Map([
 ['asm,ltm',[[770,289,294],'d7b25d1c84fab02d75e7a67e73027ccf02e72d2c902b8af358811a277d8398b7',
  '5dc75162e0e4f2715a6baad4a1ba2b1fae2a210f62ee19b45aa8d242c79bbdde']],
 ['apm,ltm',[[787,289,277],'2058f872182cc9ba7eaa8606393b672fd5f9a64f86c622fa6590eda553d34a26',
  '6fc8811a603699c9b88994a7a2af4bcd706762e4710b594833a6faed12ae6bb6']]
]);
// Keep the 135 linked-reference changes pinned independently. These 24
// additional controls concern malformed fields and mandatory dependencies,
// including one template whose reference fails before any credential check.
const tightened=new Map([
 ['asm,ltm',[[770,313,270],'04e5f02d72c9e5366b374affb99a28158a0fd2a60694b25fd5553249b35e6372',
  '9be8b97c1e00c1909b3d66b6eb78a7007e258cf63232caa66b8feea744634394']],
 ['apm,ltm',[[787,313,253],'d435a6392fae892f103b4643fc65ec40be157410286704b434727d1464f72417',
  '6c9211e3a2678794b00a56d79649711d4db2f8afc7f0042ce41f08e90de219ed']]
]);
async function dependencyChanges(){
 await prepareFull();
 const changes=new Map(),paired=new Map();
 const coupled=[
  [1,72,'01070233','WIDEIP_POOL_REFERENCE',['DNS_SCOPE','DNS_SCOPE','DNS_DEPENDENCY']],
  [4,28,'01020036','UNRESOLVED',[],['SSL_INHERITANCE']],
  [4,36,'01020036','UNRESOLVED',[],['SSL_INHERITANCE']],
  [5,91,'01070233','WIDEIP_POOL_REFERENCE',['DNS_SCOPE','DNS_DEPENDENCY']],
  [5,115,'01020056','UNRESOLVED'],
  [5,119,'01020036','UNRESOLVED'],
  [5,121,'01070341','UNRESOLVED'],
  [5,124,'01020036','DEVICE_GROUP_MEMBER',['OPAQUE']],
  [5,130,'01071af9','AVR_OFFBOX_TARGET',['OPAQUE'],['FIRST_USE_RESIDUE']],
  [5,134,'01020036','AFM_SOURCE_LIST',['OPAQUE']],
  [5,150,'01070734','URL_CATEGORY_DISPLAY_NAME',['OPAQUE']]
 ];
 for(const part of [0,1,2,3,4,5,6]){
  const record=readReceipt(part),plan=start.results.find(r=>r.part===part);
  const inputs=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(inputs,selectCases('rc88-full-apm-'+part));
  assert.equal(hash(JSON.stringify(inputs.map(c=>hash(c.text)))),record.inputs);
  assert.equal(record.inputs,plan.inputs);
  assert.deepEqual([record.part,record.version,record.build,record.unchanged,record.validationOnly,record.deploymentEnabled],
   [part,version,build,true,true,false]);
  assert.deepEqual(record.profiles.map(p=>p.modules),profiles.map(([name])=>name));
  for(const [ordinal,c] of inputs.entries()){
   assert.equal(hash(c.text),c.sha256);
   assert.ok(!paired.has(c.sha256));
   paired.set(c.sha256,{part,ordinal,plan,observations:record.reports.map(rows=>rows[ordinal])});
  }
  for(const [,i,id,code,before=[],after=[]] of coupled.filter(([p])=>p===part)){
   const digest=hash(inputs[i].text);
   assert.equal(digest,inputs[i].sha256);
   for(const p of [0,1]){
    assert.equal(plan.rows[p].strict[i],'R');
    assert.deepEqual(record.reports[p][i],[1,'MCPD_REJECTED',id]);
   }
   changes.set(digest,{id,code,before,after,archivedOnAsm:part!==1});
  }
 }
 assert.equal(changes.size,11);
 assert.equal(paired.size,1353);
 return {dependencies:changes,paired};
}

async function declarations(){
 const db=new DatabaseSync(':memory:');
 try{
  const texts=new Map(),excluded=new Set();
  const {engine}=await refresh(db,null,(id,text)=>{
   const [v,b,,digest]=id.split('/');
   assert.deepEqual([v,b,digest],[version,build,hash(text)]);
   if(/\bvcmp\b/i.test(text)){excluded.add(digest);return}
   if(texts.has(digest))assert.ok(texts.get(digest)===text);
   texts.set(digest,text);
  });
  assert.equal(engine,index.engine);
  assert.equal(hash(worker),'e702b6c1e91e5fe83de10a5f340ea7dddad8160e349c386a14b8177abe7fcb6b');
  assert.deepEqual([...excluded],['cf06c17b230bebe6c0737cd8c96b2ff81faf815a09a7efb8df008fd818bc8182']);
  assert.equal(texts.size,1353);
  assert.equal([...texts.values()].filter(t=>t.includes('@EPHEMERAL@')).length,2);
  const order=[...texts.keys()].sort();
  assert.equal(hash(JSON.stringify(order)),'4c66ab92038efd2d08dd0c8a44235ef72464f26c6746bde376ee4fdc80c4ceee');
  return order.map(digest=>[digest,texts.get(digest)]);
 }finally{db.close()}
}

test('both VE profiles replay all 1,353 unique declarations without passing any matching archived rejection',
 {timeout:180000},async t=>{
 const entries=await declarations(),{dependencies,paired}=await dependencyChanges();
 assert.equal(hash(binary),'b2a679b236a23f0c1f335c9477f9dce97a63ad0b8aae0e8b3219303ce197ecad');
 // Same-batch TMSH validation was discarded. Preserve both the original
 // merge receipts and the different result for deleting DoS in that batch.
 const sharedText=readFileSync(new URL('./rc91-ve-shared.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(sharedText),'a6609bb7973cad16f9eece94c34e10de8c0de8df66d5c0b42613770b646e4bdd');
 const shared=JSON.parse(sharedText);
 assert.deepEqual([shared.profiles,shared.validationOnly,shared.unchanged,shared.rollbackVerified,shared.deploymentEnabled],
  [start.profiles,true,true,false,false]);
 for(const report of shared.reports){
  assert.deepEqual(report.rows.slice(4),['category','category-inverse','review-category','review-category-inverse']
   .map(id=>[id,'ACCEPTED',null]));
  assert.ok(report.namespaces.some(([name,result])=>name==='sys-url-db-url-category'&&result==='OK'));
 }
 assert.deepEqual(shared.reports[0].rows.slice(2,4),[['dos','ACCEPTED',null],['dos-inverse','MCPD_REJECTED','01070295:3']]);
 assert.deepEqual(shared.reports[1].rows.slice(2,4),[['dos','UNCLASSIFIED','1:UNEXPECTED'],['dos-inverse','UNCLASSIFIED','1:UNEXPECTED']]);
 const filterText=readFileSync(new URL('./rc91-ve-filter.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(filterText),'cd2372b496f698950d9f1f942b021b081783ca8945bb848c2c34bda541a4d0f0');
 const filterReceipt=JSON.parse(filterText);
 assert.deepEqual([filterReceipt.profiles,filterReceipt.validationOnly,filterReceipt.unchanged,filterReceipt.rollbackVerified,filterReceipt.deploymentEnabled],
  [['asm,ltm','apm,ltm'],true,true,false,false]);
 assert.deepEqual(filterReceipt.reports[0].rows.slice(0,2),[['filter','UNCLASSIFIED','1:UNEXPECTED'],['filter-inverse','UNCLASSIFIED','1:UNEXPECTED']]);
 assert.deepEqual(filterReceipt.reports[1].rows.slice(0,2),[['filter','ACCEPTED',null],['filter-inverse','ACCEPTED',null]]);
 const browser={TextEncoder,TextDecoder,atob,postMessage:r=>browser.result=r};
 runInNewContext(worker,browser);
 const dir=native?mkdtempSync(join(tmpdir(),'studio-rc88-parity-')):null;
 let compared=0,elapsed=0;
 const tally={acceptedPass:0,acceptedHeld:0,rejectedFail:0,rejectedHeld:0,falsePass:0,warnings:0,templates:0,noObservation:0};
 try{
  // Use the exact bytes checked above. No shell, network, credential or fixture
  // interpolation. Keep all data files inside the private temporary directory.
  const executable=dir&&join(dir,'offline');
  if(native)writeFileSync(executable,binary,{mode:0o500,flag:'wx'});
  for(const [profile,expected,pin,preTransportPin,priorPin] of profiles){
   const historical=index.rows.filter(r=>r[2]===profile);
   const known=new Map(historical.map(row=>[row[3],row]));
   assert.equal(known.size,historical.length);
   const base=replayBase([version,build,profile].join('/')),baseline=hash(base);
   if(native)writeFileSync(join(dir,'base'),base,{mode:0o600});
   const asmRecovered=[],beforeRisk=[],holds={MONITOR_ZERO:0,POOL_PRIORITY_CAPACITY:0,RATE_MASK_SCOPE:0};
   const statuses=[],prePass=[],passes=[],preFields=[],fieldDeltas=[],preLinked=[],preClosure=[],preTransport=[],prior=[],seen=new Set(),deltas=[];
   const profileIndex=start.profiles.indexOf(profile);
   assert.notEqual(profileIndex,-1);
   for(const [digest,change] of entries){
    const ref=profile+'/'+digest;
    browser.result=null;
    await browser.onmessage({data:{mode:1,strict:true,base,change,network:'',target:version}});
    const r=structuredClone(browser.result);
    const {status,change_report:report}=r;
    assert.deepEqual([r.mode,r.target_version,r.strict,r.native_verified,r.forward_status,
     report.sha256.baseline,report.sha256.proposal,r.rollback_gate.required,r.rollback_gate.verified],
     ['merge',version,true,false,status,baseline,digest,true,status==='PASS'],ref);
    assert.ok(['PASS','FAIL','REVIEW'].includes(status),ref);
    if(status==='PASS')assert.ok(await boundMergeRecovery(r,base,change),ref);
    statuses.push(status);
    if(native){
     writeFileSync(join(dir,'proposal'),change,{mode:0o600});
     const started=performance.now();
     const p=spawnSync(executable,['merge','base','proposal','--strict','--target',version],
      {cwd:dir,env:{},timeout:10000,maxBuffer:4194304,encoding:'utf8'});
     elapsed+=performance.now()-started;
     assert.ok(!p.error&&!p.signal&&p.status==={PASS:0,FAIL:1,REVIEW:2}[status],ref);
     // Compare the whole report including diff, risk and rollback. Do not
     // serialize configuration details in assertion diagnostics.
     assert.ok(isDeepStrictEqual(JSON.parse(p.stdout),r),'Rust/WASM mismatch '+ref);
     compared++;
    }
    const row=known.get(digest);
    const limit=limits.find(x=>x.digest===digest);
    const transportCode=transport.get(digest);
    const dependency=dependencies.get(digest);
    const {part,ordinal,plan,observations}=paired.get(digest);
    const original={P:'PASS',R:'REVIEW',F:'FAIL'}[plan.rows[profileIndex].strict[ordinal]];
    const previous=dependency?'FAIL':original;
    const proof=inverseProof(part,ordinal);
    const promoted=Boolean(proof&&(proof[2]&(1<<profileIndex)));
    const asm=promoted&&proof[2]===1;
    const category=profileIndex===1&&part===5&&ordinal===149;
    const filter=profileIndex===1&&part===5&&ordinal===151;
    const operational=asm||promoted&&proof[2]===3;
    beforeRisk.push(operational||category||filter?previous:status);
    const stricter=previous!==status;
    prePass.push(promoted?previous:status);
    const field=refusalCodes[part]?.[ordinal];
    if(field)assert.ok(stricter,ref);
    preFields.push(field||promoted?previous:status);
    const changeInRules=stricter||dependency||limit||strengthened.get(digest)||(transportCode&&[transportCode,'01070734',[]]);
    preLinked.push(previous);
    preClosure.push(original);
    preTransport.push(dependency||stricter||transportCode?'REVIEW':status);
    prior.push(changeInRules?'REVIEW':status);
    if(part===5&&ordinal===145){
     assert.deepEqual(observations,[[0,'ACCEPTED'],[0,'ACCEPTED']],ref);
     assert.equal(report.decision,'BLOCK',ref);
     assert.equal(status,original,ref);
     if(profileIndex===0){
      assert.deepEqual(row.slice(6,11),['ACCEPTED','PASS',true,[],[]],ref);
      assert.equal(r.generated_rollback.script,'delete security dos profile /Common/qa_dos\n',ref);
      assert.deepEqual(report.factors.map(f=>[f.code,f.points]),[['DOS_COMBINED_DELETE',80]],ref);
     }else assert.deepEqual([status,r.rollback_gate.verified,row],['REVIEW',false,undefined],ref);
    }else if(proof?.[2]===1){
     const disabled=part===3&&ordinal===181;
     const code=disabled?'ASM_DISABLED':'ASM_ASSOCIATION';
     assert.deepEqual(observations,[[0,'ACCEPTED'],[0,'ACCEPTED']],ref);
     assert.equal(previous,'REVIEW',ref);
     if(asm){
      assert.deepEqual([profile,status,report.decision,r.applied===true],['asm,ltm','PASS','BLOCK',false],ref);
      checkStrict(part,ordinal,original,observations[profileIndex],r);
      assert.deepEqual(report.factors.map(f=>[f.code,f.points]),[[code,80],['UNTESTED',10]],ref);
      assert.equal(r.generated_rollback.command_count,part===3?7:6,ref);
      if(part===3){
       assert.deepEqual(row.slice(6,11),['ACCEPTED','REVIEW',false,[code,'LTM_POLICY_SCOPE','ROLLBACK_REQUIRED'],[]],ref);
      }else assert.equal(row,undefined,ref);
      asmRecovered.push([part,ordinal]);
     }else{
      assert.deepEqual([profile,status,report.decision,r.rollback_gate.verified,row],
       ['apm,ltm','REVIEW','BLOCK',false,undefined],ref);
      assert.ok(r.findings.some(f=>f.code===code),ref);
     }
    }else if(operational){
     // A verified inverse for new objects does not resolve their traffic risk.
     // Both profiles must independently match the pinned acceptance and script.
     const code=part===2?'MONITOR_ZERO':part===3||ordinal<=55?'POOL_PRIORITY_CAPACITY':'RATE_MASK_SCOPE';
     checkStrict(part,ordinal,original,observations[profileIndex],r);
     assert.deepEqual([previous,status,observations,report.decision,r.applied===true],
      ['REVIEW','PASS',[[0,'ACCEPTED'],[0,'ACCEPTED']],'BLOCK',false],ref);
     assert.deepEqual(report.factors.map(f=>f.code),[code,'UNTESTED'],ref);
     assert.equal(report.factors[0].points,80,ref);
     assert.equal(r.generated_rollback.command_count,part===2?5:4,ref);
     if(profile==='asm,ltm'){
      const archived=part===2&&ordinal===165?[code,'MONITOR_TIMING']:[code];
      assert.deepEqual(row.slice(6,11),['ACCEPTED','REVIEW',false,[...archived,'ROLLBACK_REQUIRED'],[]],ref);
     }else assert.equal(row,undefined,ref);
     holds[code]++;
    }else if(promoted){
     // The RC.88 archive has only ASM evidence for these objects. Keep
     // that history unchanged and bind APM to the later paired receipts.
     // APM category and filter removal are modeled only. Classification remains blocked.
     assert.deepEqual([profile,part,previous,status,row,report.decision,r.native_verified],
      ['apm,ltm',5,'REVIEW','PASS',undefined,category||filter?'BLOCK':'READY_FOR_REVIEW',false],ref);
     if(category){
      assert.deepEqual(report.factors.map(f=>[f.code,f.points]),[['URL_CATEGORY_UNTESTED',80]],ref);
      assert.equal(r.generated_rollback.script,'delete sys url-db url-category /Common/qa_category\n',ref);
     }else if(filter){
      assert.deepEqual(report.factors.map(f=>[f.code,f.points]),[['URL_FILTER_UNTESTED',80]],ref);
      assert.equal(r.generated_rollback.script,'delete apm url-filter /Common/qa_filter\n',ref);
     }
     checkStrict(part,ordinal,original,observations[profileIndex],r);
     assert.deepEqual([proof[0],proof[1],proof[2]],[digest,hash(r.generated_rollback.script),2],ref);
     assert.equal(r.generated_rollback.command_count,1);
     assert.notEqual(r.applied,true);
     passes.push(ordinal);
    }else if(stricter){
     assert.deepEqual([original,previous,status,report.decision,r.rollback_gate.verified],
      ['REVIEW','REVIEW','FAIL','BLOCK',false],ref);
     for(const [j,obs] of observations.entries()){
      assert.equal(plan.rows[j].strict[ordinal],'R',ref);
      assert.equal(plan.rows[j].forecast[ordinal],'R',ref);
      assert.equal(obs[0],1,ref);
      if(field&&part===5&&[146,147].includes(ordinal))assert.deepEqual(obs,[1,'INPUT_REJECTED'],ref);
      else assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED'].includes(obs[1]),ref);
     }
     checkStrict(part,ordinal,original,observations[profileIndex],r);
     const fail=r.findings.filter(f=>f.level==='FAIL'&&f.code!=='ROLLBACK_REQUIRED');
     assert.ok(fail.length&&fail.every(f=>f.source==='candidate'),ref);
     if(row)assert.equal(row[6],observations[profileIndex][1],ref);
     if(field){
      assert.deepEqual(observations[0],observations[1],ref);
      if(row)assert.deepEqual(row[10],observations[profileIndex].slice(2),ref);
      if(change.includes('@EPHEMERAL@')){
       assert.deepEqual([part,ordinal,observations[profileIndex],fail.map(f=>f.code)],
        [5,88,[1,'MCPD_REJECTED','01071381'],['LDAP_POOL_SELECTION']],ref);
       assert.equal(await boundMergeRecovery(r,base,change),false,ref);
      }
     }
     (field?fieldDeltas:deltas).push([part,ordinal,digest,observations,fail.map(f=>f.code),r.findings.map(f=>f.code),row?.slice(6,11)??null]);
    }else if(dependency){
     const {id,code,before,after,archivedOnAsm}=dependency;
     seen.add(digest);
     assert.deepEqual([status,report.decision,r.rollback_gate.verified],['FAIL','BLOCK',false],ref);
     const warning=k=>[k,'REVIEW','candidate'];
     assert.deepEqual(r.findings.map(f=>[f.code,f.level,f.source]),[
      ...before.map(warning),[code,'FAIL','candidate'],...after.map(warning),['ROLLBACK_REQUIRED','FAIL','rollback']
     ],ref);
     const diagnostic=r.findings[before.length].f5_reference;
     if(id==='01020056'){
      // This exact input returned 01020056, while related missing-pool
      // declarations yielded either diagnostic on these same appliances.
      assert.equal(diagnostic.message_id,undefined);
      assert.deepEqual(diagnostic.observed_ids,['01020036','01020056']);
     }else assert.equal(diagnostic.message_id,id,ref);
     if(archivedOnAsm&&profile==='asm,ltm'){
      assert.deepEqual(row.slice(6,11),['MCPD_REJECTED','REVIEW',false,[...before,code,...after,'ROLLBACK_REQUIRED'],[id]],ref);
     }else assert.equal(row,undefined,ref);
    }else if(limit){
     assert.deepEqual([status,report.decision,r.rollback_gate.verified],['FAIL','BLOCK',false],ref);
     assert.deepEqual(r.findings.map(f=>[f.code,f.level,f.source]),[
      [limit.failure,'FAIL','candidate'],...limit.reviews.map(k=>[k,'REVIEW','candidate']),['ROLLBACK_REQUIRED','FAIL','rollback']
     ],ref);
     if(profile==='asm,ltm'){
      assert.deepEqual(row.slice(6,11),['INPUT_REJECTED','REVIEW',false,[...limit.prior,'ROLLBACK_REQUIRED'],[]],ref);
     }else assert.equal(row,undefined,ref);
    }else if(changeInRules){
     const [code,diagnostic,warnings]=changeInRules;
     if(transportCode){
      assert.equal(r.findings[0].f5_reference.message_id,diagnostic,ref);
      if(row)assert.deepEqual(row[9],[code,'ROLLBACK_REQUIRED'],ref);
     }
     assert.deepEqual([status,report.decision,r.rollback_gate.verified],['FAIL','BLOCK',false],ref);
     assert.deepEqual(r.findings.map(f=>[f.code,f.level,f.source]),[
      ...warnings.map(k=>[k,'REVIEW','candidate']),[code,'FAIL','candidate'],['ROLLBACK_REQUIRED','FAIL','rollback']
     ],ref);
     if(profile==='asm,ltm'){
      assert.deepEqual(row.slice(6,9),['MCPD_REJECTED','REVIEW',false],ref);
      assert.deepEqual(row[10],[diagnostic],ref);
     }else assert.equal(row,undefined,ref);
    }
    if(!row){tally.noObservation++;continue}
    known.delete(digest);
    const [v,b,,,baseHash,template,observed,strict,restored]=row;
    assert.deepEqual([v,b,baseHash,template,strict,restored],
     [version,build,baseline,change.includes('@EPHEMERAL@'),changeInRules?'REVIEW':status,operational?false:r.rollback_gate.verified],ref);
    if(template){
     assert.equal(status,part===5&&ordinal===88?'FAIL':'REVIEW',ref);
     assert.equal(r.rollback_gate.verified,false,ref);
     tally.templates++;
    }else if(observed==='ACCEPTED'){
     tally[status==='PASS'?'acceptedPass':'acceptedHeld']++;
    }else if(observed.endsWith('_REJECTED')){
     tally[status==='PASS'?'falsePass':status==='FAIL'?'rejectedFail':'rejectedHeld']++;
    }else{
     assert.ok(observed.endsWith('_WARNING')&&status==='REVIEW',ref);
     tally.warnings++;
    }
   }
   assert.equal(known.size,0);
   assert.equal(seen.size,dependencies.size);
   const counts=values=>['PASS','FAIL','REVIEW'].map(k=>values.filter(s=>s===k).length);
   deltas.sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
   assert.equal(deltas.length,135);
   fieldDeltas.sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
   assert.equal(fieldDeltas.length,24);
   assert.deepEqual(passes.sort((a,b)=>a-b),profileIndex===1?[123,125,126,149,151]:[]);
   assert.deepEqual(holds,{MONITOR_ZERO:2,POOL_PRIORITY_CAPACITY:9,RATE_MASK_SCOPE:18});
   const expectedAsm=[125,126,127,128,130,131,132,133,135,136,137,138,140,141,142,143].map(i=>[1,i]);
   expectedAsm.push([3,142],[3,181]);
   assert.deepEqual(asmRecovered.sort(([p,i],[q,j])=>p-q||i-j),profileIndex===1?[]:expectedAsm);
   assert.deepEqual(counts(statuses),profileIndex===1?[821,313,219]:[817,313,223]);
   assert.deepEqual([counts(beforeRisk),hash(JSON.stringify(beforeRisk))],profileIndex===1?
    [[790,313,250],'598fdc76b1fe4cb06d4dd85be8cb683126f36d626872f30745634687215dda5c']:tightened.get(profile).slice(0,2));
   assert.deepEqual([counts(prePass),hash(JSON.stringify(prePass)),hash(JSON.stringify(fieldDeltas))],tightened.get(profile));
   assert.deepEqual([counts(preFields),hash(JSON.stringify(preFields)),hash(JSON.stringify(deltas))],linked.get(profile));
   assert.deepEqual([counts(preLinked),hash(JSON.stringify(preLinked))],closure.get(profile));
   assert.deepEqual(counts(preClosure),expected);
   assert.equal(hash(JSON.stringify(preClosure)),pin);
   assert.equal(hash(JSON.stringify(preTransport)),preTransportPin);
   assert.equal(hash(JSON.stringify(prior)),priorPin);
  }
  assert.deepEqual(tally,{acceptedPass:779,acceptedHeld:19,rejectedFail:271,rejectedHeld:0,
   falsePass:0,warnings:6,templates:3,noObservation:1628});
  assert.equal(compared,native?2706:0);
  t.diagnostic('Pinned historical outcomes per declaration and profile '+JSON.stringify(tally));
  t.diagnostic(native?'Native reports compared '+compared+' in '+Math.round(elapsed)+' ms of process time':
   'WASM only on this host. Run with Linux x86-64 Node.js 24 to compare all 2,706 native reports.');
 }finally{if(dir)rmSync(dir,{recursive:true,force:true})}
});
