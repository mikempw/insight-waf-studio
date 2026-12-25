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
 ['asm,ltm',[770,139,444],'29e5fff853ef13297dff9fb9140ce31ab769c493170c7f091e40f165e32a41f8',
  'e4ebfa551ae5fab84a0b0cf9a115364b531be4eadf310571539de64c8b4688d9'],
 ['apm,ltm',[787,139,427],'cc069bfd83d33863a7413c43a0ae1cd2bcf79502c7d1e0772d0442a859b7e88b',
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
  assert.equal(hash(worker),'2533bff94791dbc327739e4906e3d5962cd2d5a70e685745be6cc5ae1798e689');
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
 const entries=await declarations();
 assert.equal(hash(binary),'738237cd4b7048625d32131e6471b6bd78fe89c8516ee7105a165460465e1655');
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
  for(const [profile,expected,pin,priorPin] of profiles){
   const historical=index.rows.filter(r=>r[2]===profile);
   const known=new Map(historical.map(row=>[row[3],row]));
   assert.equal(known.size,historical.length);
   const base=replayBase([version,build,profile].join('/')),baseline=hash(base);
   if(native)writeFileSync(join(dir,'base'),base,{mode:0o600});
   const statuses=[],prior=[];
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
    const changeInRules=limit||strengthened.get(digest);
    prior.push(changeInRules?'REVIEW':status);
    if(limit){
     assert.deepEqual([status,report.decision,r.rollback_gate.verified],['FAIL','BLOCK',false],ref);
     assert.deepEqual(r.findings.map(f=>[f.code,f.level,f.source]),[
      [limit.failure,'FAIL','candidate'],...limit.reviews.map(k=>[k,'REVIEW','candidate']),['ROLLBACK_REQUIRED','FAIL','rollback']
     ],ref);
     if(profile==='asm,ltm'){
      assert.deepEqual(row.slice(6,11),['INPUT_REJECTED','REVIEW',false,[...limit.prior,'ROLLBACK_REQUIRED'],[]],ref);
     }else assert.equal(row,undefined,ref);
    }else if(changeInRules){
     const [code,diagnostic,warnings]=changeInRules;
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
     [version,build,baseline,change.includes('@EPHEMERAL@'),changeInRules?'REVIEW':status,r.rollback_gate.verified],ref);
    if(template){
     assert.equal(status,'REVIEW',ref);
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
   assert.deepEqual(['PASS','FAIL','REVIEW'].map(k=>statuses.filter(s=>s===k).length),expected);
   assert.equal(hash(JSON.stringify(statuses)),pin);
   assert.equal(hash(JSON.stringify(prior)),priorPin);
  }
  assert.deepEqual(tally,{acceptedPass:748,acceptedHeld:50,rejectedFail:135,rejectedHeld:136,
   falsePass:0,warnings:6,templates:3,noObservation:1628});
  assert.equal(compared,native?2706:0);
  t.diagnostic('Pinned historical outcomes per declaration and profile '+JSON.stringify(tally));
  t.diagnostic(native?'Native reports compared '+compared+' in '+Math.round(elapsed)+' ms of process time':
   'WASM only on this host. Run with Linux x86-64 Node.js 24 to compare all 2,706 native reports.');
 }finally{if(dir)rmSync(dir,{recursive:true,force:true})}
});
