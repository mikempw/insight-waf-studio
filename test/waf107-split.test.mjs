// Local engine regression only. The aggregate negative control has historical
// VE observations. There are no live observations for this split candidate.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {nativePath} from '../lib/plan-runtime.mjs';
import {matchesWafFixturePair} from '../lib/waf-fixture106.mjs';
import {asm34} from './rc34-asm.mjs';
import {explicitCreate,explicitDelete} from './attended-waf-explicit.mjs';
import {splitWaf107,splitWafScope} from './waf107-split.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const {version,detached,service}=splitWaf107();
const full=asm34[12].text;
const oldUndo=service.rollback.split('\n').toSpliced(2,0,explicitDelete).join('\n');
const original={...service,base:detached.base,change:full,rollback:oldUndo};

test('the only candidate removes the single ASM declaration from fixture 44 and preserves the binding',()=>{
 const f=splitWaf107();
 assert.throws(()=>splitWaf107({change:full}),/WAF_SPLIT_SCOPE/);
 assert.equal(f.scope,splitWafScope);
 assert.equal(f.source,hash(full));
 assert.equal(f.status,'CANDIDATE_ONLY');
 for(const key of ['liveTargetChecked','rollbackVerified','trafficVerified','productionApproved','deploymentEnabled'])
  assert.equal(f[key],false);
 assert.deepEqual(f.requested,{blockingMode:'disabled',enforcementMode:'transparent'});
 assert.throws(()=>{f.service.change=full},TypeError);
 assert.equal(detached.change,explicitCreate);
 assert.equal(detached.rollback,explicitDelete);
 assert.equal(detached.declaration,full.split('\n')[1]+'\n');
 assert.equal(service.base,detached.base+detached.declaration);
 assert.equal(service.change,full.replace(detached.declaration,''));
 assert.doesNotMatch(service.change,/^asm policy /m);
 assert.match(service.change,/^ltm policy \/Common\/qa_enforce .*asm enable policy \/Common\/qa_guard /m);
 assert.match(service.change,/^ltm virtual \/Common\/qa_service .*\/Common\/websecurity .*policies \{ \/Common\/qa_enforce /m);
 assert.equal(hash(service.change),'df1874021cbb43e5a8f01b81f9a524ef06ba12c6a58c9f97ec0bed92a6737b21');
 assert.equal(hash(service.rollback),'e69a7c2014dfd9c76e8b57191ce070c9a385cf6410514ae8ba9a9b0ad0328de7');
 assert.doesNotMatch(service.rollback,/delete asm/);
});

const negatives=[
 ['no policy',{...service,base:detached.base},'REVIEW','ASM_ACTION_REFERENCE'],
 ['full redeclaration',{...service,change:full},'REVIEW','STRICT_COVERAGE'],
 ['premature policy removal',{...service,rollback:oldUndo},'FAIL','ROLLBACK_INCOMPLETE'],
 ['dependency reversal',{...service,rollback:service.rollback.split('\n').reverse().join('\n')},'FAIL','TRANSACTION']
];
async function wasm({mode,base,change,rollback}){
 const ctx={TextDecoder,TextEncoder,atob,postMessage:r=>ctx.tx=structuredClone(r)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 await ctx.onmessage({data:{base,change,mode:mode==='transaction'?8:9,network:'',strict:true,target:version+'\n'+rollback}});
 assert.equal(ctx.tx.strict,true);
 assert.deepEqual(ctx.tx.change_report.sha256,{baseline:hash(base),proposal:hash(change),network:null,rollback:hash(rollback)});
 return ctx.tx;
}

test('fixture 44 passed the model but both historical exports recorded the opposite enforcement mode',async()=>{
 const input=['first','second'].map(slot=>read('evidence/waf-lifecycle-'+slot+'.json'));
 assert.equal(matchesWafFixturePair(input),true);
 for(const raw of input){
  const r=JSON.parse(raw);
  assert.equal(r.proposals[1],hash(full));
  assert.deepEqual(r.rejectedForDeployment,{fixture:44,requested:'disabled',observed:'enabled'});
  assert.equal(r.detachedCreate,hash(detached.change));
  assert.equal(r.detachedDelete,hash(detached.rollback));
 }
 const tx=await wasm(original);
 assert.equal(tx.status,'PASS');
 assert.equal(tx.rollback_gate.verified,true);
});

test('strict WASM restores the detached policy by deletion but holds the second stage despite the supplied undo',async()=>{
 const first=await wasm(detached);
 assert.equal(first.status,'PASS');
 assert.equal(first.generated_rollback.script,detached.rollback+'\n');
 assert.equal(first.rollback_gate.verified,true);
 const second=await wasm(service);
 assert.equal(second.status,'REVIEW');
 assert.equal(second.change_report.decision,'BLOCK');
 assert.equal(second.rollback_gate.verified,false);
 assert.equal(second.generated_rollback.status,'NOT_RUN');
 assert.equal(second.manual_rollback.matches_baseline,true);
 assert.deepEqual(second.manual_rollback.residual_objects,[]);
 assert.deepEqual(second.manual_rollback.steps.map(step=>step.action+' '+step.object),service.rollback.split('\n'));
 assert.deepEqual(second.coverage.gaps.map(g=>[g.source,g.object,g.codes]),[
  ['baseline','asm policy /Common/qa_guard',['PARTIAL_MODEL']],
  ['candidate','ltm policy /Common/qa_enforce',['LTM_POLICY_SCOPE']]
 ]);
});

test('missing policy, full redeclaration and unsafe rollback orders stay blocked',async()=>{
 for(const [name,input,status,code] of negatives){
  const tx=await wasm(input);
  assert.equal(tx.status,status,name);
  assert.equal(tx.change_report.decision,'BLOCK',name);
  assert.equal(tx.rollback_gate.verified,false,name);
  assert.ok(tx.findings.some(f=>f.code===code),name);
  if(status==='FAIL')assert.equal(tx.manual_rollback.matches_baseline,false,name);
 }
});

test('the native Rust reviewer and browser worker agree on every strict input',
 {skip:!existsSync(nativePath)&&'Requires the native review engine'},async()=>{
  for(const {mode,base,change,rollback} of [original,detached,service,...negatives.map(row=>row[1])]){
   const input=JSON.stringify({operation:'verify',mode,base,change,rollback,target:version,strict:true});
   const result=spawnSync(nativePath,['review','-'],{input,env:{},encoding:'utf8',windowsHide:true,timeout:15000});
   const browser=await wasm({mode,base,change,rollback});
   assert.ifError(result.error);
   assert.equal(result.status,{PASS:0,FAIL:1,REVIEW:2}[browser.status]);
   assert.deepEqual(JSON.parse(result.stdout),browser);
  }
 });
