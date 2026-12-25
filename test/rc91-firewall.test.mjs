import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
import {readObservation,profiles} from '../scripts/rc91-matrix.mjs';
import {firewallCases} from './rc91-firewall-cases.mjs';
import {filterCases} from './rc91-filter-cases.mjs';
import {transactions} from './rc29-historical.mjs';
import {firewallDraft,firewallForText} from '../public/rc91-firewall-builder.mjs';
import {firewallAlternative} from '../public/rc91-firewall-alternatives.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const sets={firewall:firewallCases(),filter:filterCases()};
const parts=Object.keys(sets);
const rows=Object.values(sets).flat();
const inputs=part=>sha(JSON.stringify(sets[part].map(r=>r.sha256)));
const target='17.5.1.6';
const rename=text=>text.replaceAll('/Common/fw91_','/Common/example_edge_');

test('the RC.29 address-list transaction was discarded and cannot establish listener merge or recovery support',()=>{
 const raw=read('./rc29-afm.json');
 assert.equal(sha(raw),'2c6f72673128206f858ab9013e88b96cdc73acbf1ed3536d9afec2f39196b887');
 const historical=JSON.parse(raw);
 assert.equal(historical.mode,'transaction-validate-only');
 assert.deepEqual(historical.commands,transactions.afm);
 assert.equal(historical.discarded,true);
 assert.equal(historical.unchanged,true);
 assert.equal(historical.proposalVerified,false);
 assert.ok(!historical.commands.some(line=>line.includes('ltm virtual')));
 const commandText=historical.commands.join('\n')+'\n';
 assert.equal(firewallForText(commandText),null);
 assert.equal(firewallAlternative(commandText),null);
});

test('the AFM builder reproduces both frozen plans with independent staged, enforced and WAF services',()=>{
 for(const [key,size,pin] of [
  ['firewall',117,'c07d3983a115f02d5e2968b8b2edaee8b821979789335f747b7661bba13ef553'],
  ['filter',51,'b9e74d028a689870a582a6c3dcdf08642bde124a5725e67c1c7a1aadd9a24df5']
 ]){
  const raw=read('./rc91-'+key+'-plan.json');
  assert.equal(sha(raw),pin);
  const plan=JSON.parse(raw);
  assert.deepEqual(plan.profiles,profiles);
  assert.equal(plan.results.length,1);
  const [part]=plan.results;
  assert.equal(part.part,key);
  assert.equal(part.inputs,inputs(key));
  assert.equal(part.rows.length,2);
  assert.deepEqual(part.rows[0],part.rows[1]);
  assert.equal(part.rows[0].strict,'R'.repeat(size));
  assert.equal(part.rows[0].forecast.length,size);
 }
 const groups={},labels=new Set();
 for(const {module,text,sha256} of rows){
  const id=module.split('/')[1],entry=firewallForText(text);
  assert.equal(sha(text),sha256);
  assert.equal(entry.id,id);
  assert.equal(entry.group,id.split('-')[0]);
  assert.ok(entry.label&&!entry.label.includes('undefined'));
  labels.add(entry.group+'/'+entry.label);
  groups[entry.group]=(groups[entry.group]??0)+1;
  assert.equal(firewallForText(text+'\n'),null);
  for(const profile of profiles){
   const d=firewallDraft(id,profile);
   assert.ok(Object.isFrozen(d)&&Object.isFrozen(d.request));
   assert.equal(d.text,text);
   assert.equal(d.base,modeledBaseline(profile));
   assert.ok(!d.base.includes('sys provision afm '));
   assert.equal(d.profile,profile);
   assert.equal(d.deploymentEnabled,false);
   const port=text.includes('/Common/clientssl { context clientside }')?443:80;
   assert.deepEqual(d.request,{source:'192.0.2.8',destination:'198.51.100.98',port,
    hostname:'shop.example.invalid',uri:'/shop/cart'});
   assert.ok(text.includes(' destination /Common/198.51.100.98:'+port+' '));
   assert.equal(text.includes(' fw-enforced-policy '),d.group!=='staged');
   assert.equal(text.includes(' fw-staged-policy '),d.group==='staged'||id.includes('-dual-'));
   assert.equal(text.includes('asm policy '),d.group==='waf');
  }
 }
 assert.equal(labels.size,168);
 assert.equal(new Set(rows.map(row=>row.sha256)).size,168);
 assert.deepEqual(groups,{enforced:57,staged:54,waf:57});
 assert.throws(()=>firewallCases('extra'));
 assert.throws(()=>filterCases('extra'));
 assert.throws(()=>firewallDraft('enforced-standard','afm,asm,ltm'));
 assert.throws(()=>firewallDraft('enforced-standard','__proto__'));
 assert.throws(()=>firewallDraft('not-a-fixture',profiles[0]));
});

async function observations(){
 const all=[];
 for(const part of parts){
  const record=await readObservation(part);
  assert.equal(record.inputs,inputs(part));
  assert.deepEqual(record.reports[0],record.reports[1]);
  for(const r of sets[part])all.push({...r,outcomes:record.reports.map(p=>p[r.index])});
 }
 return all;
}
test('AFM alternatives reference distinct accepted declarations with the same listener transport and policy attachment mode',async()=>{
 assert.equal(sha(read('./rc91-ve-matrix-firewall.json')),'6f3f9ade5a7302a45279bd326fab75117f3ece8219d53dfd438d87f22d4d4713');
 assert.equal(sha(read('./rc91-ve-matrix-filter.json')),'b5543f2a02fbd16e2262f22f69a291035b3d8854ce2cfe0f3cdd114c1fcecd2f');
 const all=await observations(),byDigest=new Map(all.map(r=>[r.sha256,r]));
 for(const {module,outcomes,text} of all){
  const id=module.split('/')[1];
  for(const [p,profile] of profiles.entries()){
   const {base,group,request}=firewallDraft(id,profile);
   const pair=await serviceComparison(base,text,profile);
   if(outcomes[p][1]==='ACCEPTED'){
    assert.equal(pair,null,id);
    continue;
   }
   assert.ok(pair&&Object.isFrozen(pair),id);
   assert.equal(pair.eligible,false);
   assert.equal(pair.deploymentEnabled,false);
   assert.equal(pair.rollbackVerified,false);
   assert.equal(pair.strict,'REVIEW');
   assert.ok(pair.advice.trim());
   const fixed=byDigest.get(pair.sha256);
   assert.ok(fixed&&fixed.module!==module,id);
   assert.equal(pair.text,fixed.text);
   assert.deepEqual(firewallAlternative(text),[pair.advice,pair.text]);
   assert.equal(firewallAlternative(text+'\n'),null);
   assert.equal(firewallForText(pair.text).group,group);
   assert.deepEqual(firewallForText(pair.text).request,request);
   assert.deepEqual(pair.text.split('\n').slice(0,2),text.split('\n').slice(0,2));
   if(text.includes('_absent')&&outcomes[p][1]==='MCPD_REJECTED'&&!text.includes('security firewall address-list '))
    assert.equal(pair.text,text.replace('_absent',''),id);
   if(text.includes('security firewall address-list ')&&!pair.text.includes('security firewall address-list ')){
    assert.match(pair.advice,/list updates/i);
    assert.ok(pair.text.includes('source { addresses { 192.0.2.8'+(/-subnet|-bad-prefix/.test(id)?'/31':'')+' } }'));
   }
   if(id.includes('-decisive')){
    assert.equal(pair.text,text.replace(/action accept(?:-decisive| decisively) /,'action accept-decisively '),id);
    assert.match(pair.advice,/accept-decisively/i);
   }
   if(group==='waf'){
    const security=text=>text.split('\n').filter(line=>line.startsWith('asm policy')||line.startsWith('ltm policy'));
    assert.deepEqual(security(pair.text),security(text),id);
   }
   assert.deepEqual(fixed.outcomes,[[0,'ACCEPTED'],[0,'ACCEPTED']],id);
   assert.equal(await serviceComparison(base+'\n',text,profile),null);
   assert.equal(await serviceComparison(base,text+'\n',profile),null);
   assert.equal(await serviceComparison(base,rename(text),profile),null);
   assert.equal(await serviceComparison(modeledBaseline('afm,'+profile),text,profile),null);
  }
 }
});

function worker(name){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:v=>ctx.tx=structuredClone(v)};
 runInNewContext(read('../public/'+name),ctx);
 return async data=>{
  ctx.tx=null;
  await ctx.onmessage({data});
  assert.ok(ctx.tx&&!ctx.tx.error,ctx.tx?.error);
  return ctx.tx;
 };
}
const verify=worker('offline-worker.js'),predict=worker('rc88-native-worker.js');
async function synthetic(profile,change){
 const base=modeledBaseline(profile);
 const tx=await verify({base,change,mode:1,target,network:'',strict:true});
 const model=await predict({base,change,target});
 assert.equal(model.proposal,sha(change));
 assert.equal(model.baseline,sha(base));
 assert.equal(model.strict,tx.status);
 assert.deepEqual(model.findings,tx.findings.map(f=>f.code));
 assert.notEqual(tx.status,'PASS');
 assert.equal(tx.rollback_gate.verified,false);
 for(const key of ['nativeVerified','deploymentEnabled','eligible'])assert.equal(model[key],false);
 const binding=bindForward(tx,model);
 if(tx.status==='FAIL'){
  assert.equal(binding,null);
  assert.equal(model.result.prediction,'REJECTION_RISK');
 }else{
  assert.equal(binding.source,'RUST_MODEL');
  assert.equal(binding.prediction,model.result.prediction);
  assert.equal(binding.blocked,true);
  assert.equal(binding.eligible,false);
 }
 assert.equal(firewallForText(change),null);
 const result=await recordedMerge(base,change,profile,target,tx);
 assert.equal(result.match,false);
 assert.equal(result.eligible,false);
 assert.equal(result.blocked,true);
 assert.notEqual(result.comparison.source,'INVALID');
 assert.notEqual(result.comparison.source,'RECORDED_VE');
 return model;
}

test('synthetic object renames retain each expected class without inheriting appliance evidence or deployment authority',async()=>{
 const all=await observations();
 for(const [p,profile] of profiles.entries())for(const {module,text,outcomes} of all){
  const model=await synthetic(profile,rename(text));
  const accepted=outcomes[p][1]==='ACCEPTED';
  assert.equal(model.strict,accepted?'REVIEW':'FAIL',module);
  if(!accepted)assert.equal(model.result.code,'STRICT_FAILURE',module);
  assert.equal(model.result.prediction,accepted?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK',module);
  assert.ok(model.result.action.trim());
 }
});

test('synthetic changes cannot provide their own AFM provisioning or reuse recorded recovery status',async()=>{
 const profile='asm,ltm',inventory=modeledBaseline(profile);
 const nominal='sys provision afm { level nominal }\n';
 for(const id of ['enforced-standard','staged-standard','waf-standard','enforced-nested']){
  const {text}=firewallDraft(id,profile);
  for(const [base,change] of [
   [inventory,text],[inventory,nominal+text],
   [inventory+'sys provision afm { level none }\n',text],
   [inventory+'sys provision afm { level minimum }\n',text]
  ]){
   const tx=await verify({base,change,mode:1,strict:true,target,network:''});
   assert.notEqual(tx.status,'PASS',id);
   assert.equal(tx.rollback_gate.verified,false);
   assert.equal(tx.native_verified,false);
  }
  const base=modeledBaseline('afm,asm,ltm');
  const tx=await verify({base,change:text,mode:1,strict:true,target,network:''});
  const linkedAddressList=id==='enforced-nested';
  assert.equal(tx.status,linkedAddressList?'REVIEW':'PASS',id);
  assert.equal(tx.rollback_gate.verified,!linkedAddressList,id);
  assert.equal(tx.native_verified,false,id);
  const record=await recordedMerge(base,text,profile,target,tx);
  assert.equal(record.match,false);
  assert.equal(record.eligible,false);
  assert.equal(await serviceComparison(base,text,profile),null);
 }
});

test('a literal source port interval can only suggest acceptance on the synthetic inventory',async()=>{
 for(const profile of profiles){
  const text=rename(firewallDraft('enforced-standard',profile).text.replace('192.0.2.8 }','192.0.2.8 } ports { 1000-2000 }'));
  const model=await synthetic(profile,text);
  assert.equal(model.strict,'REVIEW');
  assert.equal(model.result.prediction,'ACCEPTANCE_POSSIBLE');
  assert.equal(model.result.code,'PROVISIONING_CONTEXT');
  for(const key of ['nativeVerified','eligible','deploymentEnabled'])assert.equal(model[key],false);
 }
});

test('synthetic rule options outside the tested graph stay unknown and cannot clear strict checks',async()=>{
 for(const profile of profiles)for(const [id,from,to] of [
  ['staged-standard','action accept ','action accept schedule /Common/hours '],
  ['enforced-standard','ip-protocol tcp source','ip-protocol tcp log yes source'],
  ['enforced-standard','192.0.2.8 }','192.0.2.8 } ports { 2000-1000 }'],
  ['staged-standard','/Common/http { }','/Common/http { context all }'],
  ['waf-standard','blocking-mode enabled','blocking-mode disabled']
 ]){
  const text=firewallDraft(id,profile).text;
  const modified=text.replace(from,to);
  assert.notEqual(modified,text);
  const model=await synthetic(profile,rename(modified));
  assert.equal(model.strict,'REVIEW',id);
  assert.equal(model.result.prediction,'UNKNOWN',id);
 }
});

test('paired structural recovery and synthetic AFM-enabled strict rollback stay separate',async()=>{
 const audit=await serviceAudit(false,parts);
 const {firewallStructure:held,syntheticAfm:nominal}=audit;
 assert.equal(audit.accepted+audit.rejected,336);
 assert.deepEqual(audit.comparisons.firewall,{counts:{ACCEPTED:128,MCPD_REJECTED:28,SYNTAX_REJECTED:78},
  priorUnknown:170,priorDisagreements:0,priorFalsePass:0});
 assert.deepEqual(audit.comparisons.filter,{counts:{ACCEPTED:6,SYNTAX_REJECTED:96},
  priorUnknown:12,priorDisagreements:0,priorFalsePass:0});
 assert.equal(audit.accepted,134);
 assert.equal(audit.rejected,202);
 assert.equal(audit.verified,0);
 assert.equal(audit.negativeControls,0);
 assert.equal(audit.rehearsals.total,audit.accepted);
 assert.equal(audit.rehearsals.structural,audit.accepted);
 assert.deepEqual(held,{restored:134,omissions:644,premature:{policy:138,'rule-list':12}});
 assert.equal(Object.keys(audit.corrections).length*2,audit.rejected);
 assert.ok(Object.values(audit.corrections).every(n=>n===2));
 assert.deepEqual(nominal,{profile:'afm,asm,ltm',recorded:false,restored:42,omissions:199,premature:{policy:42,'rule-list':3},strict:{PASS:42,REVIEW:126}});
 for(const key of ['freshDeviceCheck','committedRecovery','trafficVerified','deploymentEnabled'])assert.equal(audit[key],false);
});
