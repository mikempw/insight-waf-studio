import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {comparePart,predict,readObservation} from '../scripts/rc91-matrix.mjs';
import {gatewaysCases} from './rc91-gateways-cases.mjs';
import {gatewaycustomCases} from './rc91-gatewaycustom-cases.mjs';
import {gatewayAudit} from '../scripts/rc91-gateway-audit.mjs';
import {gatewaysPair} from '../public/rc91-gateways-alternatives.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {bindForward,bindPrediction} from '../public/rc88-native.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const parts=[
 ['gateways',gatewaysCases(),'aecf955498d930bcad738ae26c6c7b527484b4f1fc8f463ec87eacfdf2c647f1'],
 ['gatewaycustom',gatewaycustomCases(),'f1cb28d997e5c881aefaa6504da22c89a2a9b1bc71259d477685eb47c26bcf22']
];
for(const [part,cases,pin] of parts){
 test(part+' preserves the prior forecast and checks current verdicts against independent receipts',async()=>{
  const raw=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(hash(raw),pin);
  const [blind]=JSON.parse(raw).results;
  const receipt=await readObservation(part);
  assert.equal(receipt.inputs,hash(JSON.stringify(cases.map(r=>hash(r.text)))));
  assert.equal(receipt.rollbackVerified,false);
  assert.equal(receipt.serviceRecoveryVerified,false);
  assert.deepEqual(receipt.reports[0].map(row=>row.slice(0,2)),receipt.reports[1].map(row=>row.slice(0,2)));
  const original=comparePart(blind,receipt),primary=part==='gateways';
  assert.equal(original.unknown.length,primary?20:12);
  assert.deepEqual(original.disagreements,primary?[0,1].flatMap(p=>[14,15,50,51].map(i=>[part,p,i,'ACCEPTED','R'])):[]);
  const [current]=(await predict([part])).results;
  const result=comparePart(current,receipt);
  assert.deepEqual(result.counts,primary?{ACCEPTED:72,MCPD_REJECTED:72}:{ACCEPTED:44,MCPD_REJECTED:36});
  assert.deepEqual([result.unknown,result.disagreements,result.strictConflicts],[[],[],[]]);
  for(const [p,report] of receipt.reports.entries()){
   for(const {index,text,module} of cases){
    const accepted=report[index][1]==='ACCEPTED';
    assert.equal(current.rows[p].forecast[index],accepted?'A':'R',module);
    if(!accepted)assert.notEqual(current.rows[p].strict[index],'P',module);
    if(/-(network|broadcast|omit-front|omit-back|omit-both)$/.test(module)){
     assert.equal(current.rows[p].strict[index],'R',module);
    }
    const pair=gatewaysPair(text);
    assert.equal(gatewaysPair(text+' '),null);
    if(!primary||accepted){assert.equal(pair,null);continue}
    assert.ok(Object.isFrozen(pair)&&pair[2].trim());
    assert.equal(pair[0],text);
    const replacement=cases.find(c=>c.text===pair[1]);
    assert.equal(replacement.module,module.split('-')[0]+'-standard');
    assert.equal(report[replacement.index][1],'ACCEPTED');
   }
  }
 });
}

test('a gateway hint needs the current report and cannot promote a pass to live verification',async()=>{
 const base=modeledBaseline('asm,ltm');
 const change=gatewaysCases().find(r=>r.module==='gateways/http-no-route').text.replaceAll('gw91_','other90_');
 async function run(worker,input){
  const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=structuredClone(r)};
  runInNewContext(readFileSync('public/'+worker+'.js','utf8'),ctx);
  await ctx.onmessage({data:input});
  return ctx.result;
 }
 const common={base,change,target:'17.5.1.6'};
 const tx=await run('offline-worker',{...common,mode:1,network:'',strict:true});
 const candidate=await run('rc88-native-worker',common);
 const hint=bindForward(tx,candidate);
 assert.equal(hint.prediction,'MODELED_PASS');
 assert.equal(hint.scope,'GATEWAY_SERVICE');
 assert.match(hint.action,/Neither member has a matching route/i);
 assert.equal(bindPrediction(tx,candidate),null);
 for(const flag of ['eligible','nativeVerified','rollbackVerified','deploymentEnabled'])assert.equal(hint[flag],false);
 for(const wrong of [{proposal:hash(change+' ')},{baseline:hash(base+' ')},{strict:'REVIEW'},{deploymentEnabled:true}]){
  assert.equal(bindForward(tx,{...candidate,...wrong}),null);
 }
});

test('all accepted services restore the modeled state and incomplete or unsafe removal fails',async()=>{
 const r=await gatewayAudit();
 assert.deepEqual([r.verified,r.structural,r.rejected],[96,20,108]);
 assert.deepEqual([r.omissions,r.early,r.gatewayOrder],[1048,632,120]);
 assert.equal(r.trafficVerified,false);
 assert.equal(r.committedRecovery,false);
});
