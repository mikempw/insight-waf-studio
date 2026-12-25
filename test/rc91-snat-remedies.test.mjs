import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {snatExamples} from '../public/rc91-snat-examples.mjs';
import {novelExamples} from '../public/rc91-novel-examples.mjs';
import {holdoutExamples} from '../public/rc91-holdout-examples.mjs';
import {repairsExamples} from '../public/rc91-repairs-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {predict} from './rc91-paired-services.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const stock=snatExamples(),inputs=[...novelExamples(),...holdoutExamples()],repairs=repairsExamples();
const fixed=new Map(repairs.map(r=>[r.id,r]));
const diagnostics={missing:'0107163f','no-pool':'01071811',empty:'01070147',domain:'01070710','unknown-domain':'01070973'};
const service=s=>s.replace(/^ltm snatpool .*?\n/m,'').replace(/ source-address-translation \{ [^{}]+ \}/,'');
// Compare translation shape with the original paired controls. Only the
// local namespace and documentation IPs change for this comparison.
function shape(text){
 const prefix=text.match(/^ltm virtual (\S+_)service /m)[1];
 const ips=new Map();
 return [text.match(/^ltm snatpool .*$/m)?.[0]??'',text.match(/ source-address-translation \{ [^{}]+ \}/)[0]]
  .join('\n').replaceAll(prefix,'/Common/snat91_').replace(/\b(?:\d+\.){3}\d+\b/g,ip=>{
   if(!ips.has(ip))ips.set(ip,'192.0.2.'+(25+ips.size));
   return ips.get(ip);
  });
}

test('each paired negative SNAT template has one service-preserving comparison to a paired positive template',async()=>{
 const observed=await readObservation('snat');
 assert.equal(observed.inputs,sha(JSON.stringify(stock.map(r=>sha(r.text)))));
 assert.equal(sha(JSON.stringify(repairs)),'e7a92022015408ead81f39b355140d891313547582b2e651253289ef905836b5');
 assert.throws(()=>repairsExamples('custom'));
 assert.ok(Object.isFrozen(repairs)&&repairs.every(Object.isFrozen));
 assert.equal(fixed.size,54);
 assert.equal(new Set(repairs.map(r=>r.text)).size,54);
 const totals={novel:0,holdout:0};
 for(const {id,group,text} of inputs){
  const part=id.split('-')[1];
  const idx=stock.findIndex(r=>r.id===id.replace('-'+part+'-','-'));
  assert.ok(idx>=0);
  const repair=fixed.get(id+'-repair');
  const code=diagnostics[id.split('-').slice(2).join('-')];
  assert.equal(!!repair,!!code,id);
  for(const report of observed.reports)assert.deepEqual(report[idx],code?[1,'MCPD_REJECTED',code]:[0,'ACCEPTED'],id);
  if(!repair)continue;
  totals[part]++;
  assert.equal(group,repair.group);
  assert.equal(service(repair.text),service(text),id);
  assert.equal(shape(text),shape(stock[idx].text),id);
  const target=stock.findIndex(r=>r.id===group+(id.endsWith('-missing')?'-pool':'-single'));
  for(const report of observed.reports)assert.deepEqual(report[target],[0,'ACCEPTED']);
  assert.equal(shape(repair.text),shape(stock[target].text),id);
  const addresses=text.match(/^ltm snatpool .*$/m)?.[0].match(/\b(?:\d+\.){3}\d+\b/g)??[];
  for(const ip of addresses)assert.ok(repair.text.includes(ip),id);
 }
 assert.deepEqual(totals,{novel:30,holdout:24});
});

test('offline forecasts change only to advisory acceptance on the 54 comparisons in each modeled inventory',async()=>{
 for(const profile of profiles)for(const {id,text} of inputs){
  const repair=fixed.get(id+'-repair');
  if(!repair)continue;
  const base=modeledBaseline(profile);
  for(const change of [text,repair.text]){
   const model=await predict({base,change,target:'17.5.1.6'});
   assert.equal(model.proposal,sha(change));
   assert.equal(model.baseline,sha(base));
   assert.equal(model.eligible,false);
   assert.equal(model.nativeVerified,false);
   assert.equal(model.deploymentEnabled,false);
   if(change===text)assert.equal(model.result.prediction,'REJECTION_RISK',id);
   else assert.ok(['ACCEPTANCE_POSSIBLE','MODELED_PASS'].includes(model.result.prediction),id);
  }
 }
});
