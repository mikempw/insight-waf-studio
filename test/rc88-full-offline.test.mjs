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
 ['asm,ltm',[770,131,452],'e4ebfa551ae5fab84a0b0cf9a115364b531be4eadf310571539de64c8b4688d9'],
 ['apm,ltm',[787,131,435],'9d516a16c4dae216e9dc9aa89b33fd2697714ef097d4dc657f57d252c7ab1f89']
];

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
  assert.equal(hash(worker),'53cbb996abd7ece301ea146e92e27a7aabe4353fff734bdbf231a5945d99b398');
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
 assert.equal(hash(binary),'767f45d25f533c1065f99e6509c076959bc23cfab71df2ea4881e0c1095273e0');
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
  for(const [profile,expected,pin] of profiles){
   const historical=index.rows.filter(r=>r[2]===profile);
   const known=new Map(historical.map(row=>[row[3],row]));
   assert.equal(known.size,historical.length);
   const base=replayBase([version,build,profile].join('/')),baseline=hash(base);
   if(native)writeFileSync(join(dir,'base'),base,{mode:0o600});
   const statuses=[];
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
    if(!row){tally.noObservation++;continue}
    known.delete(digest);
    const [v,b,,,baseHash,template,observed,strict,restored]=row;
    assert.deepEqual([v,b,baseHash,template,strict,restored],
     [version,build,baseline,change.includes('@EPHEMERAL@'),status,r.rollback_gate.verified],ref);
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
  }
  assert.deepEqual(tally,{acceptedPass:748,acceptedHeld:50,rejectedFail:127,rejectedHeld:144,
   falsePass:0,warnings:6,templates:3,noObservation:1628});
  assert.equal(compared,native?2706:0);
  t.diagnostic('Pinned historical outcomes per declaration and profile '+JSON.stringify(tally));
  t.diagnostic(native?'Native reports compared '+compared+' in '+Math.round(elapsed)+' ms of process time':
   'WASM only on this host. Run with Linux x86-64 Node.js 24 to compare all 2,706 native reports.');
 }finally{if(dir)rmSync(dir,{recursive:true,force:true})}
});
