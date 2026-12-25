import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {buildService} from '../public/rc91-service-builder.mjs';
import {recordedMerge,modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import extended from '../public/rc91-extended-data.mjs';

const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=text=>createHash('sha256').update(text).digest('hex');
const raw=read('./rc91-ve-matrix-links.json');
const receipt=JSON.parse(raw);
const profiles=['asm,ltm','apm,ltm'];
const version='17.5.1.6',build='0.0.25';
const diagnostic={
 'server-profile':'01020036','tls-parent':'01020036',monitor:'01070022',
 'asm-action':'01020036','ltm-policy':'01020036','apm-policy':'01071c08',
 'apm-profile':'01020036',firewall:'01070712','dns-pool':'01070233',vlan:'01070335'
};
await prepareFull();
const rows=selectCases('rc88-full-asm-links');

function worker(file){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:value=>ctx.result=structuredClone(value)};
 runInNewContext(read('../public/'+file),ctx);
 return async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  assert.ok(ctx.result&&!ctx.result.error,ctx.result?.error);
  return ctx.result;
 };
}
const strict=worker('offline-worker.js'),predict=worker('rc88-native-worker.js');

async function replay(draft){
 const {baseline:base,proposal:change,profile:modules}=draft;
 assert.equal(base,modeledBaseline(modules));
 const input={base,change,target:version};
 const tx=await strict({...input,mode:1,strict:true,network:''});
 const query={modules,version,build,baselineSha256:hash(base),proposalSha256:hash(change)};
 const ref=matrixLookup(query);
 const report=await recordedMerge(base,change,modules,version,tx);
 assert.equal(tx.native_verified,false);
 assert.equal(report.eligible,false);
 for(const flag of ['eligible','nativeVerified','deploymentEnabled'])assert.equal(report.comparison[flag],false);
 return {ref,tx,report,input};
}

// Restore the reference from the actual advice, not from a precomputed map.
// A different prefix must keep its own object names and stock profile paths.
function generate(row,profile,prefix){
 const [name,link]=row.module.split('/');
 const members=name.split('+');
 const settings={profile,prefix,asm:members.includes('asm'),apm:members.includes('apm'),
  afm:members.includes('afm'),dns:members.includes('gtm'),net:members.includes('net')};
 const forward=link==='forward';
 const draft=buildService(forward?settings:{...settings,link,missing:true});
 assert.equal(draft.customized,prefix!=='st91');
 assert.equal(draft.proposal,row.text.replaceAll('/Common/st91_','/Common/'+prefix+'_'));
 if(forward)return {draft,name};
 const paths=draft.remedy.match(/\/Common\/[\w-]+/g);
 assert.equal(paths.length,2);
 assert.equal(paths[0],'/Common/'+prefix+'_gap');
 assert.equal(draft.proposal.split(paths[0]).length,2);
 const repaired=draft.proposal.replace(...paths);
 assert.notEqual(repaired,draft.proposal);
 return {draft,name,link,repaired};
}

test('the pinned verify-merge receipt pairs 208 missing links with 32 accepted services on each profile',async()=>{
 assert.equal(hash(raw),'9aadd2075d28184f93bb4a5407b3e0cb8ab3b4745a2c249df481a1ac56adfb59');
 assert.equal(extended.receipts.links,hash(raw));
 assert.equal(receipt.inputs,hash(JSON.stringify(rows.map(r=>r.sha256))));
 assert.equal(receipt.part,'links');
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 assert.deepEqual([receipt.version,receipt.build],[version,build]);
 assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.deploymentEnabled],[true,true,false]);
 for(const [p,profile] of profiles.entries()){
  const accepted=new Map(),rejected=new Set();
  for(const row of rows){
   const {draft,name,link,repaired}=generate(row,profile,'st91');
   const {ref,tx,report}=await replay(draft);
   const expected=link?[1,'MCPD_REJECTED',diagnostic[link]]:[0,'ACCEPTED'];
   for(const peer of [p,1-p])assert.deepEqual(receipt.reports[peer][row.index],expected,row.module);
   assert.equal(ref.exact,true);
   assert.equal(ref.eligible,false);
   assert.equal(ref.native,expected[1]);
   assert.equal(ref.proposalSha256,row.sha256);
   assert.equal(report.match,true);
   assert.equal(report.comparison.source,'RECORDED_VE');
   assert.equal(report.record.native,expected[1]);
   if(!link){
    accepted.set(name,row);
    continue;
   }
   assert.equal(report.blocked,true);
   assert.equal(tx.rollback_gate.verified,false);
   assert.equal(ref.recordedAt,new Date(receipt.finished).toISOString());
   assert.deepEqual(ref.codes,[diagnostic[link]]);
   assert.deepEqual(ref.peerCodes,ref.codes);
   assert.deepEqual(report.comparison.codes,ref.codes);
   const fixed=accepted.get(name);
   assert.equal(repaired,fixed.text);
   assert.equal(hash(repaired),fixed.sha256);
   rejected.add(row.sha256);
  }
  assert.equal(accepted.size,32);
  assert.equal(rejected.size,208);
 }
});

// No observed MCPD diagnostic is attached to a renamed input. The Rust
// prediction concerns the direction of the decision only.
test('unseen names retain offline rejection and one-link repairs without any exact VE evidence',async()=>{
 for(const profile of profiles){
  const references=new Map(),risks=new Set();
  let strictFailures=0;
  for(const row of rows){
   const {draft,name,link,repaired}=generate(row,profile,'East-Case_29');
   assert.notEqual(hash(draft.proposal),row.sha256);
   const {ref,tx,report,input}=await replay(draft);
   assert.equal(ref,null);
   assert.equal(report.match,false);
   assert.equal(report.record,undefined);
   assert.equal(report.comparison.source,'MODEL_ONLY');
   assert.deepEqual(report.comparison.codes,[]);
   const model=await predict(input);
   const result=bindForward(tx,model);
   if(link){
    // A hard failure has no advisory binding, even with a new prefix.
    const failed={
     'dns-pool':['WIDEIP_POOL_REFERENCE'],'apm-policy':['ACCESS_POLICY_REFERENCE'],
     firewall:['AFM_POLICY_REFERENCE'],'asm-action':['ASM_ACTION_REFERENCE','UNRESOLVED']
    }[link]??['UNRESOLVED'];
    assert.equal(result,null);
    assert.deepEqual([tx.status,model.strict,model.result.prediction,model.result.code],
     ['FAIL','FAIL','REJECTION_RISK','STRICT_FAILURE']);
    assert.deepEqual(tx.findings.filter(f=>f.level==='FAIL').map(f=>f.code),
     [...failed,'ROLLBACK_REQUIRED'],row.module);
    assert.deepEqual([model.eligible,model.nativeVerified,model.deploymentEnabled],[false,false,false]);
    strictFailures++;
   }else{
    assert.equal(result.source,'RUST_MODEL');
    for(const flag of ['eligible','nativeVerified','deploymentEnabled','rollbackVerified'])assert.equal(result[flag],false);
   }
   if(!link){
    assert.ok(['ACCEPTANCE_POSSIBLE','MODELED_PASS'].includes(result.prediction));
    references.set(name,draft.proposal);
    continue;
   }
   assert.equal(tx.change_report.decision,'BLOCK');
   assert.equal(report.blocked,true);
   assert.equal(tx.rollback_gate.verified,false);
   assert.equal(repaired,references.get(name));
   risks.add(hash(draft.proposal));
  }
  assert.equal(references.size,32);
  assert.equal(risks.size,208);
  assert.equal(strictFailures,208);
 }
});
