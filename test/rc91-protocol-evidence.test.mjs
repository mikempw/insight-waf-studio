import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {protocolIndex} from '../scripts/rc91-protocol-index.mjs';
import {protocolVectors,checkProtocolReceipt} from './rc91-protocol-trial.mjs';
import {labBase,pairedProtocol,pairedTransient,tmshForecast} from '../public/rc91-tmsh.mjs';
import data from '../public/rc91-protocol-data.mjs';

const source=readFileSync('test/rc91-ve-protocol.json','utf8');
const receipt=checkProtocolReceipt(JSON.parse(source));
const vectors=protocolVectors();
const controls=new Map([
 ['tcp-udp','TCP_UDP_PROFILE'],['udp-tcp','UDP_TCP_PROFILE'],['tcp-mixed','TCP_UDP_PROFILE'],
 ['udp-mixed','UDP_TCP_PROFILE'],['udp-http','UDP_HTTP_PROFILE'],
 ['tcp-reversed-client','SSL_CONTEXT'],['tcp-reversed-server','SSL_CONTEXT'],
 ['tcp-client-only','TCP_CONTEXT_INCOMPLETE'],['tcp-server-only','TCP_CONTEXT_INCOMPLETE'],
 ['tcp-http-client','HTTP_CONTEXT_INCOMPLETE'],['member-conflict','ADDRESS_CONFLICT'],
 ['member-duplicate','POOL_MEMBER_DUPLICATE']
]);
const warnings=new Map([['udp-client','UDP_CLIENTSSL_REVIEW'],['udp-server','UDP_SERVERSSL_REVIEW']]);

test('the published protocol index requires the reviewed paired evidence',async()=>{
 const normalized=source.replaceAll('\r\n','\n');
 const {index,module}=protocolIndex(normalized);
 assert.equal(module,readFileSync('public/rc91-protocol-data.mjs','utf8').replaceAll('\r\n','\n'));
 assert.deepEqual(index,data);
 assert.equal(protocolIndex(normalized.replaceAll('\n','\r\n')).module,module);
 assert.throws(()=>protocolIndex(normalized.replace('01070096:3','01070734:3')));
 assert.throws(()=>protocolIndex(normalized.replace('ACCEPTED','INCONCLUSIVE')));
 const text=vectors[0].commands.join('\n');
 const original=data.examples.tcp;
 try{
  data.examples.tcp+=' ';
  assert.equal(await pairedProtocol(text),null);
 }finally{data.examples.tcp=original}
 assert.equal((await pairedProtocol(text)).id,'tcp');
});

test('all paired rejections offer exact forward alternatives accepted by both VEs',async()=>{
 let corrections=0;
 for(const [i,{id,commands}] of vectors.entries()){
  const text=commands.join('\n'),record=await pairedProtocol(text);
  assert.equal(record.id,id);
  assert.equal(record.count,commands.length);
  assert.equal(record.started,receipt.started);
  assert.equal(record.finished,receipt.finished);
  assert.equal(record.status,'HOLD');
  assert.equal(record.validationOnly,true);
  assert.equal(record.unchanged,true);
  assert.ok(Object.isFrozen(record)&&Object.isFrozen(record.observations)&&record.observations.every(Object.isFrozen));
  for(const key of ['nativeVerified','eligible','rollbackVerified','reentryAuthorized','deploymentEnabled'])
   assert.equal(record[key],false);
  for(const [p,rows] of receipt.reports.entries()){
   assert.deepEqual(rows[i],[id,record.outcome,record.code]);
   assert.deepEqual(record.observations[p],{profile:receipt.profiles[p],bucket:record.bucket,code:record.code,outcome:record.outcome});
  }
  assert.deepEqual(await pairedProtocol(commands.join('\r\n')+'\r\n'),record);
  assert.equal(await pairedTransient(text),null);
  for(const altered of [text+' ',text+'\n\n',text.replaceAll('qa_origin','qa_other'),commands.toReversed().join('\n')])
   assert.equal(await pairedProtocol(altered),null);
  if(record.bucket==='R'){
   const alternative=await pairedProtocol(record.alternative);
   assert.equal(alternative.bucket,'A',id);
   assert.equal(alternative.outcome,'ACCEPTED');
   assert.equal(alternative.alternative,null);
   assert.equal(alternative.eligible,false);
   assert.ok(vectors.some(v=>v.id===alternative.id&&v.commands.join('\n')===record.alternative));
   corrections++;
  }else assert.equal(record.alternative,null);
 }
 assert.equal(corrections,12);
});

test('strict protocol forecasts match both paired receipts without looking up names or upgrading traffic checks',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.r=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 async function run(base,change){
  await ctx.onmessage({data:{base,change,mode:7,strict:true,target:'17.5.1.6',network:''}});
  return structuredClone(ctx.r);
 }
 for(const [i,{id,commands}] of vectors.entries()){
  const original=commands.join('\n'),failure=controls.get(id),warning=warnings.get(id);
  const result=failure?'MCPD_REJECTED':'ACCEPTED';
  assert.ok(receipt.reports.every(rows=>rows[i][1]===result),id);
  // Renaming a synthetic service tests generalization, with no assigned VE verdict.
  for(const text of [original,original.replaceAll('qa_','unrecorded_')]){
   if(text!==original)assert.equal(await pairedProtocol(text),null);
   const tx=await run(labBase,text);
   if(text===original&&process.platform==='linux'&&process.arch==='x64'){
    const native=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{env:{},timeout:5000,
     input:JSON.stringify({operation:'verify',mode:'transaction',strict:true,target:'17.5.1.6',base:labBase,change:text})});
    assert.equal(native.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status],id);
    assert.deepEqual(JSON.parse(native.stdout),tx,id);
   }
   assert.equal(tx.status,failure?'FAIL':warning?'REVIEW':'PASS',id);
   assert.equal(tx.native_verified,false);
   if(failure||warning){
    assert.ok(tx.findings.some(f=>f.source==='candidate'&&f.code===(failure||warning)&&f.level===tx.status),id);
    assert.equal(tx.change_report.decision,'BLOCK',id);
    assert.equal(tx.rollback_gate.verified,false,id);
   }
   assert.equal(await tmshForecast(tx,labBase,text,run),failure?'REJECTION_RISK':'ACCEPTANCE_POSSIBLE',id);
   assert.equal(await tmshForecast(tx,labBase,text+' ',run),'UNKNOWN');
   assert.equal(await tmshForecast(tx,labBase+'\n',text,run),'UNKNOWN');
  }
 }
});
