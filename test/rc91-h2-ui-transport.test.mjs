// Direct receipts and the installed index answer different questions. The
// rejection and traffic comparisons must never replace the original verdict.
import {strict as assert} from 'node:assert';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {h2Draft,h2ForInputs} from '../public/rc91-h2-builder.mjs';
import {h2Examples} from '../public/rc91-h2-examples.mjs';
import {h2routerExamples} from '../public/rc91-h2router-examples.mjs';
import {h2modeExamples} from '../public/rc91-h2mode-examples.mjs';
import {h2extraExamples} from '../public/rc91-h2extra-examples.mjs';
import {fastpathExamples,fastpathPair} from '../public/rc91-fastpath-examples.mjs';
import {transportReviewPair} from '../public/rc91-transport-review.mjs';
import {serviceComparison,transportReviewComparison} from '../public/rc91-service-comparison.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const profiles=['asm,ltm','apm,ltm'];
const additional=fastpathExamples();
const previous={h2:h2Examples(),h2router:h2routerExamples(),h2mode:h2modeExamples(),h2extra:h2extraExamples()};
const aliases=[
 ...previous.h2mode.filter(r=>r.id==='clear-fast'),
 ...previous.h2extra.filter(r=>['bridge-udp','bridge-udp-reuse','bridge-sni-both','bridge-sni-implicit'].includes(r.id))
].map(row=>({...row,id:row.id.replace('-','-review-')}));
const old=[...previous.h2,...previous.h2router,...aliases];

function observations(suites){
 const map=new Map();
 for(const [name,rows] of Object.entries(suites)){
  const record=JSON.parse(readFileSync(new URL('rc91-ve-matrix-'+name+'.json',import.meta.url)));
  assert.equal(record.inputs,hash(JSON.stringify(rows.map(row=>hash(row.text)))));
  assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
  assert.deepEqual([record.validationOnly,record.unchanged,record.rollbackVerified,record.deploymentEnabled],
   [true,true,false,false]);
  for(const [i,{text}] of rows.entries())map.set(text,record.reports.map(r=>r[i][1]));
 }
 return map;
}

test('FastL4 transport, IP protocol and earlier IDs remain distinct and exactly bound',()=>{
 const all=[...old,...additional];
 assert.deepEqual([old.length,additional.length],[183,96]);
 for(const key of ['text','id'])assert.equal(new Set(all.map(r=>r[key])).size,all.length);
 for(const {id,text} of all)for(const profile of profiles){
  const row=h2Draft(id,profile);
  assert.equal(row.text,text);
  assert.deepEqual(h2ForInputs(row.base,text,profile),row);
  assert.ok(Object.isFrozen(row.request));
  assert.equal(row.deploymentEnabled,false);
  if(!id.includes('-fp-')&&!id.includes('-review-'))continue;
  const {destination,protocol,hostname,uri}=row.request;
  assert.equal(destination,id.includes('-fp-')?'198.51.100.186':'198.51.100.185');
  assert.ok(text.includes(' destination /Common/'+destination+':443 ip-protocol '+protocol+' '));
  assert.equal(protocol,row.stack.transport);
  assert.equal(hostname,protocol==='udp'?'':'shop.example.invalid');
  assert.equal(uri,protocol==='udp'?'':'/');
  if(!id.includes('-fp-'))continue;
  const mode=id.split('-')[2];
  assert.equal(protocol,mode.endsWith('udp')?'udp':'tcp');
  assert.equal(row.stack.entries[0].path,'/Common/'+(mode.startsWith('fast')?'fastL4':mode));
  assert.ok(text.includes('members { /Common/fplab_node:443 { } }'));
  assert.ok(!text.includes(' monitor '));
 }
});

async function checkComparison(row,receipts){
 const {text,id}=row;
 const gateway=['terminating-sni','bridge-sni','terminating-routerssl','bridge-routerssl',
  'bridge-review-sni-both','bridge-review-sni-implicit'].includes(id);
 const statuses=receipts.get(text);
 assert.ok(statuses);
 const pair=transportReviewPair(text);
 const refused=statuses.every(status=>['MCPD_REJECTED','INPUT_REJECTED','SYNTAX_REJECTED'].includes(status));
 if(pair)assert.deepEqual(statuses,['ACCEPTED','ACCEPTED'],id);
 for(const modules of profiles){
  const {base}=h2Draft(id,modules);
  const original=matrixLookup({modules,version:'17.5.1.6',build:'0.0.25',
   baselineSha256:hash(base),proposalSha256:hash(text)});
  assert.equal(original.exact,true,id);
  const correction=await serviceComparison(base,text,modules);
  const comparison=await transportReviewComparison(base,text,modules);
  assert.equal(!!correction,refused,id);
  assert.equal(!!comparison,!!pair,id);
  const fastHttp=text.includes(' /Common/fastL4 { ')&&text.includes(' /Common/http { ');
  const udpTls=text.includes(' ip-protocol udp ')&&/ context (client|server)side /.test(text);
  assert.equal(!!comparison,original.native==='ACCEPTED'&&(gateway||fastHttp||udpTls),id);
  if(!correction&&!comparison)continue;
  if(comparison){
   assert.equal(original.native,'ACCEPTED');
   assert.equal(original.strict,'PASS');
   if(gateway){
    assert.ok(text.includes(' serverssl-use-sni enabled '),id);
    assert.ok(!comparison.text.includes(' serverssl-use-sni '),id);
   }else{
    assert.ok(comparison.text.includes(' ip-protocol tcp '),id);
    assert.ok(comparison.text.includes(' /Common/tcp { '),id);
    assert.ok(!comparison.text.includes(' /Common/fastL4 '),id);
   }
   assert.deepEqual([comparison.advice,comparison.text],pair);
   assert.equal(comparison.strict,'PASS');
   assert.equal(comparison.trafficReview,true);
   assert.equal(comparison.nativeVerified,false);
  }
  const alternative=comparison??correction;
  assert.notEqual(alternative.text,text);
  assert.deepEqual(receipts.get(alternative.text),['ACCEPTED','ACCEPTED'],id);
  assert.equal(hash(alternative.text),alternative.sha256);
  for(const key of ['eligible','deploymentEnabled','rollbackVerified'])assert.equal(alternative[key],false);
 }
 return pair?'review':refused?'refused':'accepted';
}

test('nine earlier accepted declarations keep a traffic review alongside the separate comparison',async()=>{
 const records=observations(previous);
 const offered=old.filter(row=>transportReviewPair(row.text));
 assert.equal(offered.length,9);
 for(const row of offered)assert.equal(await checkComparison(row,records),'review');
});

test('each transport correction preserves TLS direction and flags protocol changes',()=>{
 const records=observations({fastpath:additional});
 let corrected=0;
 for(const row of additional){
  const pair=fastpathPair(row.text);
  if(records.get(row.text).every(v=>v==='ACCEPTED')){
   assert.equal(pair,null,row.id);
   continue;
  }
  assert.ok(pair,row.id);
  const [advice,text]=pair,target=additional.find(r=>r.text===text);
  assert.equal(target.group,row.group);
  assert.deepEqual(records.get(text),['ACCEPTED','ACCEPTED'],row.id);
  if(row.text.includes('ip-protocol udp')){
   assert.ok(text.includes('ip-protocol tcp'));
   assert.match(advice,/UDP to TCP changes the service protocol/);
  }
  corrected++;
 }
 assert.equal(corrected,55);
});

test('missing prerequisites and accepted transport reviews are classified independently',async t=>{
 const records=observations({...previous,fastpath:additional});
 const counts={accepted:0,review:0,refused:0};
 for(const row of additional){
  const type=await checkComparison(row,records);
  const correction=fastpathPair(row.text);
  assert.equal(Boolean(correction),type==='refused',row.id);
  counts[type]++;
 }
 assert.deepEqual(counts,{accepted:25,review:16,refused:55});
 t.diagnostic(JSON.stringify(counts));
});

test('changed transport drafts and imported baselines lose both comparison paths',async()=>{
 for(const id of ['clear-review-fast','bridge-review-udp-reuse','bridge-sni','origin-fp-fasttcp-http','bridge-fp-udp-h2']){
  for(const profile of profiles){
   const {base,text}=h2Draft(id,profile);
   for(const args of [[base,text+' ',profile],[base+' ',text,profile],[base,text,null],
    [base,text,profiles.find(p=>p!==profile)],[base,text.replace('ip-protocol','description edited ip-protocol'),profile]]){
    assert.equal(h2ForInputs(...args),null);
    assert.equal(await serviceComparison(...args),null);
    assert.equal(await transportReviewComparison(...args),null);
   }
  }
 }
});
