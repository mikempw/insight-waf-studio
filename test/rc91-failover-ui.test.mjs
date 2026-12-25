import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {failoverExamples} from '../public/rc91-failover-examples.mjs';
import {siteHistory} from '../public/rc91-failover-history.mjs';
import {mountFlow} from '../public/rc91-flow.mjs';
import {adminFlagsExamples} from '../public/rc91-adminflags-examples.mjs';
import {edgeExamples} from '../public/rc91-edge-examples.mjs';
import {checkDnsSite,dnsQueryMatches,failoverRequest} from '../public/rc91-failover-builder.mjs';
import {sitesForInputs,sitesComparison} from '../public/rc91-sites-builder.mjs';

const profiles=['asm,ltm','apm,ltm'];
const rows=failoverExamples();
const query=failoverRequest.dns_query;
const [east,west]=Object.keys(query.health);
const hash=s=>createHash('sha256').update(s).digest('hex');

test('edge91 VIP and pool names shared by admin and DNS examples cannot swap request presets',async()=>{
 const previous={document:globalThis.document,Option:globalThis.Option};
 const profile='asm,ltm',baseline=modeledBaseline(profile);
 try{
  globalThis.Option=class{};
  for(const {id,text:proposal} of [...adminFlagsExamples(),...edgeExamples()]){
   const elements=[];
   function node(){
    const element={add(){},append(){},insertBefore(){},setAttribute(){}};
    elements.push(element);
    return element;
   }
   globalThis.document={createElement:node};
   await mountFlow(node(),{draft:{baseline,proposal,profile},current:()=>true});
   const field=name=>elements.find(el=>el.id===name);
   const dns=proposal.includes('gtm wideip a ');
   assert.equal(Boolean(field('vEdgeProbes')),dns,id);
   assert.equal(Boolean(field('vDnsQuery')),dns,id);
   const ip=field('vFlowDestination').value;
   const service=ip+(ip.includes(':')?'.':':')+field('vFlowPort').value;
   assert.ok(proposal.includes('ltm virtual /Common/edge91_vip { destination /Common/'+service+' '),id);
  }
 }finally{
  Object.assign(globalThis,previous);
 }
});

test('failover presets only seed exact inventories and keep the HTTPS endpoint independent',()=>{
 assert.equal(rows.length,66);
 assert.equal(new Set(rows.map(row=>row.id)).size,rows.length);
 assert.equal(new Set(rows.map(row=>row.text)).size,rows.length);
 assert.ok(Object.isFrozen(query.health));
 assert.deepEqual(query,{name:'site91.example.invalid',health:{
  '/Common/site91_east_host:site91_east_service':'available','/Common/site91_west_host:site91_west_service':'available'
 }});
 for(const profile of profiles)for(const {id,group,text} of rows){
  const base=modeledBaseline(profile),row=sitesForInputs(base,text,profile);
  assert.equal(row.id,id);
  assert.equal(row.deploymentEnabled,false);
  assert.equal(row.failover,true);
  assert.equal(row.request,failoverRequest);
  for(const transport of ['udp','tcp'])assert.ok(text.includes('destination /Common/'+row.request.destination+':'+row.request.port+' ip-protocol '+transport+' '));
  if(group==='dns')assert.equal(row.https,null);
  else assert.deepEqual(row.https,{destination:'198.51.100.111',port:443,hostname:query.name,uri:'/'});
  assert.equal(sitesForInputs(base,text+' ',profile),null);
  assert.equal(sitesForInputs(base+'\n',text,profile),null);
  assert.equal(sitesForInputs(base,text,profiles.find(p=>p!==profile)),null);
 }
});

test('historical reply counts stay tied to RC.41 and convey no proposal validation',()=>{
 const rc41=JSON.parse(readFileSync('test/rc41-sites.json','utf8'));
 assert.equal(siteHistory.proposalVerified,false);
 assert.equal(rc41.proposalVerified,false);
 assert.equal(siteHistory.version,rc41.version);
 assert.equal(siteHistory.build,rc41.build);
 assert.deepEqual(siteHistory.phases,rc41.samples.map((sample,i)=>({
  phase:['before','outage','return'][i],east:rc41.monitor[i][0],west:rc41.monitor[i][1],
  eastReplies:sample.split('4').length-1,westReplies:sample.split('5').length-1
 })));
 assert.deepEqual(rc41.samples,['44444444','55555555','44444444']);
 assert.ok(rows.every(row=>!Object.hasOwn(row,'history')));
});

test('site name normalization leaves lookup and case-sensitive health keys intact',()=>{
 assert.ok(dnsQueryMatches(undefined,undefined));
 assert.ok(!dnsQueryMatches(undefined,query));
 assert.ok(!dnsQueryMatches(query,undefined));
 assert.ok(dnsQueryMatches({...query,name:'Site91.EXAMPLE.invalid.'},{...query,health:{[west]:'available',[east]:'available'}}));
 for(const echo of [{name:'other.invalid'}, {health:null}, {health:{[east]:'available'}},
  {health:{[east]:'unknown',[west]:'available'}},{health:{...query.health,other:'offline'}},
  {health:{[east.toUpperCase()]:'available',[west]:'available'}}])assert.ok(!dnsQueryMatches(query,{...query,...echo}));
});

test('candidate display withholds contradictory or overstated DNS responses',()=>{
 const positive={status:'CANDIDATE',member:east,address:'198.51.100.111',port:443,reason:'assumption',
  native_verified:false,health_verified:false,traffic_verified:false,response_verified:false};
 const check=(fields={},health=query.health,listener='CANDIDATE')=>checkDnsSite(
  {dns:{status:listener},dns_site:{...positive,...fields}},{...query,health});
 assert.ok(check());
 for(const badge of ['native_verified','traffic_verified','health_verified','response_verified']){
  assert.ok(!check({[badge]:true}));
  assert.ok(!check({[badge]:undefined}));
 }
 for(const invalid of [{address:'host'},{address:'256.0.0.1'},{member:'invalid'},{port:0},{port:65536},{status:'VERIFIED'}])
  assert.ok(!check(invalid));
 assert.ok(!check({},query.health,'BLOCKED'));
 assert.ok(!check({},{[east]:'offline',[west]:'available'}));
 assert.ok(!check({},{[east]:'available',[west]:'unknown'}));
 const empty={member:null,address:null,port:null};
 assert.ok(!check({status:'UNRESOLVED'}));
 assert.ok(check({...empty,status:'UNRESOLVED'}));
 assert.ok(!check({...empty,status:'NO_AVAILABLE'}));
 assert.ok(check({...empty,status:'NO_AVAILABLE'},{[east]:'offline',[west]:'offline'}));
});

test('paired refusals compare to the same DNS, LTM or WAF service only',async()=>{
 const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-failover.json','utf8'));
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 assert.equal(receipt.inputs,hash(JSON.stringify(rows.map(row=>hash(row.text)))));
 assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.rollbackVerified&&!receipt.deploymentEnabled);
 for(const [i,{id,group,text}] of rows.entries()){
  const [a,b]=receipt.reports.map(report=>report[i][1]);
  assert.equal(a,b,id);
  for(const profile of profiles){
   const base=modeledBaseline(profile);
   const alternative=await sitesComparison(base,text,profile);
   assert.equal(await sitesComparison(base,text+'\n',profile),null);
   assert.equal(await sitesComparison(base+' ',text,profile),null);
   if(a==='ACCEPTED'){assert.equal(alternative,null);continue}
   assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(a));
   assert.ok(alternative,id);
   assert.ok(!alternative.deploymentEnabled&&!alternative.rollbackVerified&&!alternative.eligible);
   assert.equal(alternative.sha256,hash(alternative.text));
   const candidate=sitesForInputs(base,alternative.text,profile);
   if(id.endsWith('-missing-profile')){
    assert.equal(candidate.id,group+'-failover-derived');
    assert.equal(candidate.text.replace('ltm profile dns /Common/site91_query { defaults-from /Common/dns }\n',''),text);
    assert.match(alternative.advice,/leaves both listener references intact/);
   }else assert.equal(candidate.id,group+'-failover-standard');
   for(const report of receipt.reports)assert.equal(report[rows.findIndex(row=>row.id===candidate.id)][1],'ACCEPTED');
  }
 }
});
