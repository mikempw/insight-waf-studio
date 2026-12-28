// QA-only offline worker. This process never receives the VE address, SSH
// session or MCPD results. Resolve all implementation code in the package.
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {runInNewContext} from 'node:vm';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import {isDeepStrictEqual as same} from 'node:util';

const check=x=>{if(!x)throw Error('NEGATIVE_OFFLINE')};
const file=name=>pathToFileURL(resolve(name)).href;
let phase='input';
async function run(){
 const stream=createInterface({input:process.stdin,crlfDelay:Infinity});
 const [line]=await once(stream,'line');
 stream.close();
 process.stdin.pause();
 check(line.length<=45000000);
 const {platform,snapshot,inventory,changes}=JSON.parse(line);
 check(process.arch==='x64'&&['docker','win32','linux'].includes(platform)&&
  process.platform===(platform==='docker'?'linux':platform)&&Array.isArray(changes)&&changes.length===10);
 phase='package';
 const {planQualification}=await import(file('lib/plan-qualification.mjs'));
 check(planQualification());
 const {nativePath}=await import(file('lib/plan-runtime.mjs'));
 const {normalizeStandaloneSelf,modelListing,qualifyTransaction}=await import(file('lib/verified-plan.mjs'));
 const {hash,decodeInventory}=await import(file('lib/live-verify.mjs'));
 const {combinedConstraint}=await import(file('public/rollback-evidence.mjs'));
 const raw=decodeInventory(inventory),base=modelListing(normalizeStandaloneSelf(raw,snapshot));
 const ctx={TextEncoder,TextDecoder,atob,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const target='17.5.1.6',rows=[];
 for(const [i,change] of changes.entries()){
  phase='row-'+i;
  check(typeof change==='string'&&change.length<=4096);
  ctx.tx=null;
  await ctx.onmessage({data:{mode:7,base,change,target,network:'',strict:true}});
  const result=spawnSync(nativePath,['review','-'],{env:{},windowsHide:true,timeout:20000,maxBuffer:16777216,
   input:JSON.stringify({operation:'verify',mode:'transaction',base,change,target,strict:true})});
  // A nonzero exit on its own is never evidence of a modeled rejection.
  check(!result.error&&[0,1,2].includes(result.status));
  const tx=JSON.parse(result.stdout);
  check(same(tx,ctx.tx)&&tx.status===['PASS','FAIL','REVIEW'][result.status]&&
   tx.strict===true&&!tx.error&&tx.native_verified===false&&tx.applied===false&&
   tx.change_report.sha256.baseline===hash(base)&&tx.change_report.sha256.proposal===hash(change));
  const findings=[...new Set(tx.findings.map(f=>f.code))];
  check(findings.length<=24&&findings.every(c=>/^[A-Z][A-Z0-9_]{1,63}$/.test(c)));
  const constraint=combinedConstraint(tx)?.code??null;
  // Exercise the actual deployment guard for every single-direction
  // proposal, including the fixed-tag forward and its Auto correction.
  let guard='PAIR';
  if(i!==7&&i!==9){
   try{await qualifyTransaction(raw,change,snapshot);guard='READY'}
   catch(error){
    check(/^RUST_[A-Z_]+$|^(?:RISK_BLOCK|ROLLBACK_BLOCK)$/.test(error.message));
    guard=error.message;
   }
  }
  rows.push({digest:hash(change),rust:tx.status,wasm:ctx.tx.status,findings,constraint,guard});
 }
 await new Promise((done,reject)=>process.stdout.write(JSON.stringify({platform,inventory:hash(raw),rows})+'\n',
  err=>err?reject(err):done()));
}
run().then(()=>process.exit(0),()=>process.stderr.write('NEGATIVE_OFFLINE '+phase+'\n',()=>process.exit(1)));
