// The paired appliance results cover forward validation only. These
// offline removals do not establish a usable session or a live rollback.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {accessExamples} from '../public/rc91-access-examples.mjs';
import {accessfixExamples} from '../public/rc91-accessfix-examples.mjs';
import {accessprobeExamples} from './rc91-accessprobe-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {structuralCandidate,rehearseStructure} from '../public/rc91-structural-inverse.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
const examples=accessExamples(),version='17.5.1.6',build='0.0.25';
const chain=['apm profile access /Common/path91_access','apm policy access-policy /Common/path91_policy',
 'apm policy policy-item /Common/path91_start','apm policy policy-item /Common/path91_deny',
 'apm policy agent ending-deny /Common/path91_agent','apm policy customization-group /Common/path91_ui'];

async function inspect(data){
 ctx.tx=null;
 await ctx.onmessage({data});
 const tx=ctx.tx;
 assert.ok(tx&&!tx.error,tx?.error);
 assert.equal(tx.strict,true);
 assert.equal(tx.native_verified,false);
 assert.notEqual(tx.applied,true);
 return tx;
}
async function fixture(change,modules=profiles[0]){
 const base=modeledBaseline(modules);
 const tx=await inspect({mode:1,base,change,network:'',target:version,strict:true});
 return {base,change,modules,tx,version,build};
}
function held(proof){
 assert.ok(proof&&Object.isFrozen(proof)&&proof.blocked&&proof.structuralMatch);
 for(const key of ['eligible','deploymentEnabled','nativeVerified','rollbackVerified'])assert.equal(proof[key],false);
}
async function incomplete({base,change},lines){
 const undo=lines.join('\n');
 const tx=await inspect({base,change,mode:9,network:'',target:version+'\n'+undo,strict:true});
 assert.equal(tx.change_report.sha256.rollback,hash(undo));
 assert.equal(tx.status,'FAIL');
 assert.equal(tx.rollback_gate.verified,false);
 assert.equal(tx.manual_rollback.matches_baseline,false);
 assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
 return tx.manual_rollback;
}
function order(undo,tx){
 const lines=undo.split('\n'),objects=lines.map(line=>line.slice(7));
 assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).toSorted());
 assert.equal(objects[0],'ltm virtual /Common/path91_vip');
 const names=objects.filter(o=>chain.includes(o));
 assert.deepEqual(names,chain.filter(name=>names.includes(name)));
 for(const [i,obj] of objects.entries())if(obj.startsWith('apm policy customization-group ')){
  assert.ok(i>objects.indexOf(chain[0])&&i>objects.indexOf(chain[4]));
 }
 assert.ok(objects.indexOf('ltm pool /Common/path91_pool')<objects.indexOf('ltm node /Common/path91_node'));
 if(objects.includes('asm policy /Common/path91_guard')){
  const index=objects.indexOf('ltm policy /Common/path91_front');
  assert.ok(index>0&&index<objects.indexOf('asm policy /Common/path91_guard'));
 }
 return lines;
}

async function modeledDeny(data){
 const {base,change,tx}=data;
 const empty=change.includes(' { type access-policy }');
 const script=tx.generated_rollback.script;
 assert.ok(script);
 const replay=await inspect({base,change,mode:9,network:'',target:version+'\n'+script,strict:true});
 for(const result of [tx,replay]){
  assert.equal(result.status,'PASS');
  assert.equal(result.rollback_gate.verified,true);
  assert.equal(result.generated_rollback.native_verified,false);
  assert.equal(result.change_report.decision,'BLOCK');
  assert.ok(result.change_report.factors.some(f=>f.code===(empty?'ACCESS_PROFILE_REVIEW':'APM_PAIR')&&
   f.points===80&&(empty||f.reason.includes('Deny'))));
 }
 assert.equal(replay.manual_rollback.matches_baseline,true);
 assert.equal(replay.change_report.sha256.rollback,hash(script));
 assert.equal(await acceptedReview(data,inspect),null);
 return script.trimEnd();
}

async function catalog(part,rows,expected,expectedOmissions){
 const record=await readObservation(part);
 assert.equal(record.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
 for(const [p,modules] of profiles.entries()){
  let accepted=0,omissions=0;
  for(const [i,{id,text}] of rows.entries()){
   const data=await fixture(text,modules);
   let undo=await structuralCandidate(data);
   if(record.reports[p][i][1]!=='ACCEPTED'){
    assert.equal(undo,null,id);
    assert.equal(await rehearseStructure(data,inspect),null,id);
    continue;
   }
   accepted++;
   if(modules==='apm,ltm'&&/^(access|hook)-(empty|fix-(classic|classic-localized|default|localized-default|full))$/.test(id)){
    assert.equal(undo,null,id);
    undo=await modeledDeny(data);
   }else{
    assert.equal(data.tx.status,'REVIEW',id);
    assert.equal(data.tx.rollback_gate.verified,false);
    assert.ok(undo,id);
    const proof=await rehearseStructure(data,inspect);
    assert.equal(proof?.outcome,'STRUCTURAL_ONLY',id);
    assert.equal(proof.inverse,hash(undo));
    assert.equal(proof.negativeControls,1);
    held(proof);
    const review=await acceptedReview(data,inspect);
    assert.equal(review?.kind,'STRUCTURAL_ONLY',id);
    held(review);
   }
   const lines=order(undo,data.tx);
   if(id.endsWith('fix-default')||id.endsWith('fix-localized-default')){
    // No custom logout page was declared. Never try to remove a built-in.
    assert.ok(lines.every(line=>!line.includes('customization-group')),id);
    if(data.tx.status==='PASS'){
     const misplaced=lines.filter(line=>line!=='delete '+chain[1]);
     const profile=misplaced.indexOf('delete '+chain[0]);
     assert.ok(profile>0);
     misplaced.splice(profile,0,'delete '+chain[1]);
     const wrong=await incomplete(data,misplaced);
     assert.equal(wrong.steps[profile].status,'FAILED',id);
    }
   }
   for(const [j,line] of lines.entries()){
    const bad=await incomplete(data,lines.toSpliced(j,1));
    assert.ok(bad.residual_objects.includes(line.slice(7)),id+' '+line);
    omissions++;
   }
  }
  assert.equal(accepted,expected);
  assert.equal(omissions,expectedOmissions);
 }
}

test('exact paired access acceptances retain the strict gate through structural replay and every omission',
 ()=>catalog('access',examples,6,48));

test('Deny services with explicit or default logout settings gain modeled undo only on nominal APM',
 ()=>catalog('accessfix',accessfixExamples(),15,159));

test('the independent prediction sample grants no catalog rehearsal',async()=>{
 const record=await readObservation('accessprobe');
 let modeled=0;
 for(const modules of profiles)for(const [i,{id,text}] of accessprobeExamples().entries()){
  const data=await fixture(text,modules);
  assert.equal(await structuralCandidate(data),null,id);
  let ran=false;
  assert.equal(await rehearseStructure(data,()=>{ran=true}),null,id);
  assert.equal(ran,false,id);
  if(data.tx.status==='PASS'){
   modeled++;
   assert.equal(modules,'apm,ltm');
   assert.ok(record.reports.every(rows=>rows[i][1]==='ACCEPTED'));
   const lines=(await modeledDeny(data)).split('\n');
   for(let j=0;j<lines.length;j++)await incomplete(data,lines.toSpliced(j,1));
  }
 }
 assert.equal(modeled,18);
});

test('listener, profile, policy, start, ending, agent and referenced customization groups cannot be removed early',async()=>{
 for(const modules of profiles)for(const group of ['access','hook','waf']){
  const data=await fixture(accessfixExamples().find(r=>r.id===group+'-fix-full').text,modules);
  const modeled=modules==='apm,ltm'&&group!=='waf';
  const lines=order(modeled?await modeledDeny(data):await structuralCandidate(data),data.tx);
  const steps=['ltm virtual /Common/path91_vip',...chain].map(name=>'delete '+name);
  for(let i=1;i<steps.length;i++){
   const early=lines.filter(s=>s!==steps[i]);
   const at=early.indexOf(steps[i-1]);
   early.splice(at,0,steps[i]);
   const bad=await incomplete(data,early);
   assert.equal(bad.steps[at].status,'FAILED',steps[i]);
  }
  const extras=lines.filter(s=>s.startsWith('delete apm policy customization-group ')&&s!==steps.at(-1));
  assert.equal(extras.length,5);
  for(const line of extras){
   const early=lines.filter(s=>s!==line);
   const at=early.indexOf(steps[1]);
   early.splice(at,0,line);
   const bad=await incomplete(data,early);
   assert.equal(bad.steps[at].status,'FAILED',line);
  }
 }
});

test('unmeasured graph, baseline drift, and altered manual replay cannot inherit a paired proof',async()=>{
 const data=await fixture(examples.find(r=>r.id==='access-wrong-ui').text);
 assert.ok(await structuralCandidate(data));
 for(const change of [data.change.replaceAll('path91_','client_'),data.change.replace('caption Start','caption Initial'),
   data.change.replace('type ending-deny','type ending-allow'),data.change+' ']){
  const custom=await fixture(change);
  assert.equal(await structuralCandidate(custom),null);
  let ran=false;
  assert.equal(await rehearseStructure(custom,()=>{ran=true}),null);
  assert.equal(ran,false);
 }
 for(const edit of [x=>x.base+=x.change.split('\n')[0]+'\n',x=>x.build='0.0.26',
  x=>x.tx.changes.pop(),x=>x.tx.change_report.changes[0].action='modify',x=>x.tx.rollback_gate.verified=true]){
  const altered=structuredClone(data);
  edit(altered);
  assert.equal(await structuralCandidate(altered),null);
 }
 assert.equal(await rehearseStructure(data,async input=>{
  const tx=await inspect(input);
  tx.manual_rollback.steps.reverse();
  return tx;
 }),null);
});
