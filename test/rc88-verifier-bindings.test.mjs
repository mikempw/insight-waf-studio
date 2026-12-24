// Browser handlers with an in-memory DOM, real packaged WASM and a mock API.
// No browser transport, credentials or device sessions are needed.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {verification} from '../public/verification.mjs';
import {documentOf} from '../public/document.mjs';
import {workerBytes} from './rc88-cross-trial.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const policy='\uFEFF{"policy":{"name":"demo","enforcementMode":"blocking"}}\n';
const base='#TMSH-VERSION: 17.5.1.6\nltm node /Common/n { address 192.0.2.11 connection-limit 10 }\n';
const change='modify ltm node /Common/n connection-limit 11';

function harness(t,withPolicy=false){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(workerBytes(),ctx);
 const fixture={},nodes=new Map(),downloads=[],calls=[];
 function node(){
  return {options:[],value:'',defaultValue:'',dataset:{},textContent:'',querySelectorAll:()=>[],
   querySelector:()=>node(),append(){},replaceChildren(){},addEventListener(){},close(){},focus(){},scrollIntoView(){}};
 }
 const $=id=>{if(!nodes.has(id))nodes.set(id,node());return nodes.get(id)};
 const state=withPolicy?{original:documentOf(policy),doc:documentOf(policy.trim())}:{};
 class Worker{
  async postMessage(data){
   await ctx.onmessage({data});
   const result=structuredClone(ctx.result);
   fixture.mutate?.(data,result);
   if(data.mode===7)fixture.tx=result;
   this.onmessage({data:result});
  }
  terminate(){}
 }
 const globals={document:{createElement:node},window:node(),confirm:()=>true,Worker,Option:class{}};
 for(const [key,value] of Object.entries(globals)){
  const prior=Object.getOwnPropertyDescriptor(globalThis,key);
  globalThis[key]=value;
  t.after(()=>{if(prior)Object.defineProperty(globalThis,key,prior);else delete globalThis[key]});
 }
 const snapshot={id:'test',host:'example.invalid',expires:Date.now()+600000,base,sha256:sha(base),version:'17.5.1.6',build:'0.0.25'};
 const api=async(op,args)=>{
  if(op==='verify/inspect')return snapshot;
  assert.equal(op,'verify/compare');
  calls.push(args);
  const {sha256,decision}=fixture.tx.change_report;
  fixture.duringCompare?.();
  return {state:'verified',native:'NATIVE_PASS',agreement:'BOTH_PASS',unchanged:true,
   validationOnly:true,deploymentApproved:false,rehearsed:true,expires:snapshot.expires,
   version:snapshot.version,build:snapshot.build,proposal:sha256.proposal,inverse:sha256.rollback,
   baseline:sha256.baseline,risk:decision,reviewRequired:decision==='REVIEW',
   profile:'a'.repeat(64),fullBaseline:'b'.repeat(64),...fixture.response};
 };
 const verifier=verification({$,work:{state:()=>state},api,secured:fn=>fn(),host:()=>snapshot.host,
  download:(name,body)=>downloads.push({name,body})});
 t.after(()=>verifier.clear());
 async function ready(proposal=change){
  $('vBatch').value=proposal;
  await $('vInspect').onclick();
  await $('vRun').onclick();
  $('vIP').value=snapshot.host;
  $('vIP').oninput();
  assert.equal($('vSend').disabled,false,$('vState').textContent);
 }
 return Object.assign(fixture,{$,state,downloads,calls,ready,snapshot});
}

test('policy export retains the exact verified bytes and rejects silent edits or document replacement',async t=>{
 const {$,state,downloads}=harness(t,true);
 for(const branch of ['policy','temporary','transaction']){
  $('vClear').onclick();
  if(branch==='temporary')$('vBatch').value=change;
  if(branch==='transaction')$('vSample').onclick();
  await $('vRun').onclick();
  assert.equal($('vSavePolicy').disabled,false,branch);
  $('vSavePolicy').onclick();
  assert.deepEqual(downloads.pop(),{name:'original-policy.json',body:policy});
  if(branch==='policy')state.doc.raw+=' ';
  if(branch==='temporary')state.original=documentOf(policy);
  if(branch==='transaction')state.original.raw+=' ';
  $('vSavePolicy').onclick();
  assert.equal(downloads.length,0);
  assert.equal($('vSavePolicy').disabled,true);
 }
});

test('policy changes during replay and contradictory worker responses cannot issue a download',async t=>{
 const h=harness(t,true),{$}=h;
 for(const mutate of [()=>{h.state.original.raw+=' '},(_data,result)=>{result.compared=false}]){
  h.mutate=mutate;
  await $('vRun').onclick();
  $('vSavePolicy').onclick();
  assert.equal($('vSavePolicy').disabled,true);
  assert.equal(h.downloads.length,0);
 }
});

test('the trusted action binds the reviewed batch before and after dispatch',async t=>{
 const h=harness(t),{$}=h;
 await h.ready();
 $('vBatch').value+=' ';
 await $('vSend').onclick();
 assert.equal(h.calls.length,0);
 await h.ready();
 h.duringCompare=()=>{$('vBatch').value+=' '};
 await $('vSend').onclick();
 assert.equal(h.calls.length,1);
 assert.notEqual($('vNative').textContent,'Validated');
 assert.equal($('vSave').disabled,true);
 delete h.duringCompare;
 await h.ready();
 await $('vSend').onclick();
 assert.deepEqual(h.calls.at(-1),{id:'test',confirm:'example.invalid',change});
 assert.equal($('vNative').textContent,'Validated',$('vResult').textContent);
 $('vSave').onclick();
 const report=JSON.parse(h.downloads.pop().body);
 assert.equal(report.device.proposal,sha(change));
 assert.equal(report.device.inverse,sha(report.tx.generated_rollback.script));
});

test('wrong snapshot evidence cannot be labeled validated or unchanged',async t=>{
 const h=harness(t),{$}=h;
 for(const fault of [{native:'NATIVE_NONZERO'},{agreement:'DIFFERENT'},{unchanged:false},
  {baseline:'0'.repeat(64)},{proposal:'0'.repeat(64)},{inverse:'0'.repeat(64)},
  {expires:0},{validationOnly:false},{deploymentApproved:true},{reviewRequired:true},
  {risk:'REVIEW'},{rehearsed:false},{version:'21.1'},{build:'0.0.24'},{profile:null},{fullBaseline:null}]){
  await h.ready();
  h.response=fault;
  await $('vSend').onclick();
  assert.equal($('vNative').textContent,'Unverified',JSON.stringify(fault));
  assert.doesNotMatch($('vResult').textContent,/Running snapshot unchanged/);
  $('vSave').onclick();
  assert.deepEqual(JSON.parse(h.downloads.pop().body).device,{state:'unverified'});
 }
 h.response={state:'blocked',native:'NATIVE_NONZERO',agreement:'DIFFERENT',messageId:'01070061'};
 await h.ready();
 await $('vSend').onclick();
 assert.equal($('vNative').textContent,'Check result');
 assert.match($('vResult').textContent,/MCPD 01070061/);
});

test('trusted submission stops for mismatched baseline or edits during hashing and preserves modeled risk',async t=>{
 const h=harness(t,true),{$}=h;
 h.snapshot.sha256='0'.repeat(64);
 await h.ready();
 await $('vSend').onclick();
 assert.equal(h.calls.length,0);
 h.snapshot.sha256=sha(base);
 await h.ready();
 const pending=$('vSend').onclick();
 h.state.doc.raw+=' ';
 await pending;
 assert.equal(h.calls.length,0);
 h.snapshot.base=base+'ltm pool /Common/blue { members { /Common/n:8080 { address 192.0.2.11 } } monitor /Common/tcp }\n';
 h.snapshot.sha256=sha(h.snapshot.base);
 const proposal='modify ltm pool /Common/blue monitor /Common/http';
 await h.ready(proposal);
 await $('vSend').onclick();
 assert.equal(h.calls.length,1);
 assert.equal(h.calls[0].change,proposal);
 assert.equal($('vNative').textContent,'Review required');
 assert.match($('vResult').textContent,/Deployment is blocked/);
});
