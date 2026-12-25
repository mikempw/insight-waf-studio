// Synthetic requests inspect configured attachments only. Even when the VE
// accepted the declaration, no persistence record or TMM selection is known.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {mountFlow} from '../public/rc91-flow.mjs';
import {recordedMerge} from '../public/merge-generator.mjs';
import {firewallExamples} from '../public/rc91-firewall-examples.mjs';
import {persistenceDraft} from '../public/rc91-persistence-builder.mjs';
import {persistenceCases} from './rc91-persistence-cases.mjs';
import {derivedCases} from './rc91-derived-cases.mjs';
import observations from './rc91-ve-matrix-persistence.json' with {type:'json'};
import customObservations from './rc91-ve-matrix-derived.json' with {type:'json'};

const sha=text=>createHash('sha256').update(text).digest('hex');
const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
const cases=persistenceCases(),derived=derivedCases(),profiles=['asm,ltm','apm,ltm'];
const version='17.5.1.6',prefix='/Common/stick91_',cookie='/Common/cookie',src='/Common/source_addr',missing=prefix+'missing';
const attached={
 cookie:[[cookie],cookie,null],source:[[src],src,null],plain:[[],null,null],
 fallback:[[cookie],cookie,src],reverse:[[src],src,cookie],
 'same-cookie':[[cookie],cookie,cookie],'same-source':[[src],src,src],
 'only-source':[[],null,src],'only-cookie':[[],null,cookie],
 missing:[[missing],missing,null],'missing-fallback':[[cookie],cookie,missing],
 two:[[cookie,src],null,null],implicit:[[cookie,src],null,null],
 first:[[cookie,src],cookie,null],second:[[cookie,src],src,null],
 duplicate:[[cookie,cookie],null,null],unset:[[cookie],null,null],'implicit-cookie':[[cookie],null,null]
};
function example(id,profile=profiles[0]){
 const {text,base,request}=persistenceDraft(id,profile);
 return {change:text,base,request:{...request,protocol:'tcp',vlan:''}};
}
async function inspect({base,change,undo,request},flow=JSON.stringify(request)){
 ctx.tx=null;
 await ctx.onmessage({data:{base,change,flow,network:'',strict:true,mode:undo?9:1,
  target:undo?version+'\n'+undo:version}});
 const r=ctx.tx;
 assert.ok(r&&!r.error&&!r.applied,r?.error);
 assert.equal(r.strict,true);
 assert.equal(r.native_verified,false);
 assert.equal(r.change_report.sha256.baseline,sha(base));
 assert.equal(r.change_report.sha256.proposal,sha(change));
 if(undo)assert.equal(r.change_report.sha256.rollback,sha(undo));
 return r;
}
async function audit({change,request}){
 ctx.tx=null;
 await ctx.onmessage({data:{base:change,change:'',mode:3,strict:true,network:'',target:version,flow:JSON.stringify(request)}});
 assert.equal(ctx.tx.flow.status,'BASELINE');
 return ctx.tx.flow.before;
}

test('all six service groups preserve primary, explicit default and fallback separately in the Rust trace',async()=>{
 assert.equal(cases.length,108);
 for(const {module,text} of cases){
  const id=module.split('/')[1],group=id.split('-')[0],key=id.slice(group.length+1);
  const fixture=example(id);
  assert.equal(fixture.change,text);
  // A baseline audit explores even malformed combinations. The separate
  // merge check below decides whether a proposed trace may be displayed.
  const t=await audit(fixture);
  assert.equal(t.virtual,prefix+'service',id);
  assert.deepEqual([t.persistence,t.default_persistence,t.fallback_persistence],attached[key],id);
  assert.equal(t.profiles.includes('/Common/clientssl'),!['tcp','http'].includes(group));
  assert.equal(t.profiles.includes('/Common/http'),group!=='tcp');
  assert.equal(t.profiles.includes(prefix+'access'),['combined','access'].includes(group));
  assert.equal(t.profiles.includes('/Common/websecurity'),['combined','waf'].includes(group));
  if(group==='waf'||group==='combined'){
   assert.equal(t.outcome,'UNRESOLVED_POLICY');
   assert.equal(t.pool,null);
   assert.deepEqual(t.members,[]);
   assert.equal(t.waf.enforcement_verified,false);
  }else{
   assert.equal(t.pool,prefix+'pool');
   assert.deepEqual(t.members.map(m=>m.address),['192.0.2.81','192.0.2.82']);
  }
 }
});

test('synthetic request checks cannot promote a failed merge or select a member on either modeled inventory',async()=>{
 for(const profile of profiles)for(const {module} of [...cases,...derived]){
  const id=module.split('/')[1],fixture=example(id,profile);
  const plain=await inspect(fixture,null),r=await inspect(fixture);
  assert.equal(r.forward_status,plain.forward_status,id);
  assert.equal(r.flow.before.outcome,'NO_MATCH');
  assert.match(r.flow.scope,/persistence records.*individual member selection are not simulated/);
  if(plain.forward_status==='FAIL'){
   assert.equal(r.flow.status,'NOT_RUN');
   assert.equal(r.flow.after,null);
   assert.equal(r.rollback_gate.verified,false);
   continue;
  }
  const after=r.flow.after;
  assert.equal(after.virtual,prefix+'service');
  assert.equal(after.selected_member,undefined);
  assert.equal(after.persistence_record,undefined);
  assert.equal(after.default_pool,prefix+'pool');
  if(after.waf){
   assert.equal(after.waf.enforcement_verified,false);
   assert.equal(after.pool,null);
   assert.equal(r.flow.review,true);
  }else assert.equal(after.member_count,2);
 }
});

const listener='ltm virtual '+prefix+'service ';
const restore='modify '+listener+'persist replace-all-with { /Common/cookie { default yes } } fallback-persistence /Common/source_addr\n';
function removeAttachments(undo=restore){
 const fixture=example('http-fallback');
 return {...fixture,base:fixture.base+fixture.change,change:listener+'{ persist none fallback-persistence none }\n',undo};
}
test('the same configured pool can lose both attachments, and restoring only the default leaves a different path',async()=>{
 for(const undo of [restore,restore.replace(' fallback-persistence '+src,''),restore.replace(src,cookie)]){
  const r=await inspect(removeAttachments(undo)),f=r.flow;
  assert.equal(f.status,'CHANGED');
  assert.equal(f.pool_changed,false);
  assert.deepEqual(f.changed_fields,['persistence','fallback_persistence','default_persistence']);
  assert.equal(f.before.default_persistence,cookie);
  assert.equal(f.before.fallback_persistence,src);
  assert.deepEqual(f.after.persistence,[]);
  assert.equal(f.after.default_persistence,null);
  assert.equal(f.after.fallback_persistence,null);
  assert.equal(f.rollback.matches_modeled_path,undo===restore);
  assert.equal(r.manual_rollback.matches_baseline,undo===restore);
  if(undo===restore)assert.deepEqual(f.rollback.trace,f.before);
  else{
   assert.equal(r.status,'FAIL');
   assert.equal(r.rollback_gate.verified,false);
  }
 }
});

test('ambiguous option sequences never assign a default by position',async()=>{
 const fixture=example('http-cookie');
 for(const options of ['default yes default no','default yes default yes','default yes unknown value','unknown default yes']){
  const t=await audit({...fixture,change:fixture.change.replace('default yes',options)});
  assert.equal(t.default_persistence,null,options);
 }
});

test('a synthetic enforced firewall stop precedes persistence, while a staged drop leaves configuration visible',async()=>{
 const request={...example('http-cookie').request,source:'192.0.2.8',destination:'198.51.100.98'};
 const fixtures=firewallExamples();
 for(const id of ['enforced-drop','staged-drop','waf-drop','waf-standard']){
  const raw=fixtures.find(row=>row.id===id).text;
  const change=raw.replace(' profiles {',' persist { /Common/cookie { default yes } } profiles {');
  assert.notEqual(raw,change);
  const t=await audit({change,request});
  assert.equal(t.firewall.traffic_verified,false);
  if(id==='enforced-drop'||id==='waf-drop'){
   assert.equal(t.outcome,'AFM_DROP');
   assert.equal(t.persistence,undefined);
   assert.equal(t.waf,undefined);
   assert.equal(t.pool,null);
  }else{
   assert.equal(t.default_persistence,cookie);
   if(id==='staged-drop'){
    assert.equal(t.firewall.staged.action,'drop');
    assert.equal(t.pool,'/Common/fw91_pool');
   }else assert.equal(t.waf.enforcement_verified,false);
  }
 }
});

// Exercise the actual rendering and stale-input guards without running a
// browser. Synthetic controls can replace the worker trace, never the review.
function node(tag){
 return {tag,children:[],append(...items){this.children.push(...items)},
  replaceChildren(...items){this.children=items},setAttribute(){},add(){}};
}
const all=el=>[el,...el.children.flatMap(all)];
const content=el=>all(el).map(n=>n.textContent).filter(Boolean).join('\n');
async function render(fixture,{edit,flags={},patchRequest=false}={}){
 const prior={document:globalThis.document,Option:globalThis.Option};
 try{
  globalThis.document={createElement:node};
  globalThis.Option=class{};
  const panel=node('div');
  const find=id=>all(panel).find(n=>n.id==='vFlow'+id);
  const original=await inspect(fixture,null),snapshot=structuredClone(original);
  await mountFlow(panel,{draft:{baseline:fixture.base,proposal:fixture.change},original,
   current:()=>true,inspectFlow:async raw=>{
    const tx=await inspect(fixture,raw);
    if(edit)edit(tx);
    return tx;
   },...flags});
  const initial=find('Destination').value;
  if(patchRequest)for(const key of ['Source','Destination','Port','Hostname','Uri'])
   find(key).value=String(fixture.request[key[0].toLowerCase()+key.slice(1)]);
  await find('Run').onclick();
  assert.deepEqual(original,snapshot);
  const status=find('Status').textContent;
  const result=content(find('Result'));
  const panels=all(panel).filter(n=>n.className==='flowPersistence').map(content);
  find('Source').oninput();
  assert.equal(content(find('Result')),'');
  return {initial,result,status,panels};
 }finally{
  for(const [k,v] of Object.entries(prior)){
   if(v===undefined)delete globalThis[k];else globalThis[k]=v;
  }
 }
}

test('the persistence card names attachments without treating the client IP or a cookie as a live record',async()=>{
 for(const group of ['tcp','http','https','waf','access','combined']){
  const key=group==='tcp'?'source':'fallback';
  const {initial,panels,result}=await render(example(group+'-'+key));
  assert.equal(initial,'198.51.100.99');
  assert.equal(panels.length,1,group);
  const [card]=panels;
  assert.ok(card.includes('Primary · '+(group==='tcp'?src:cookie)));
  assert.ok(card.includes('Explicit default · '+(group==='tcp'?src:cookie)));
  assert.ok(card.includes('Fallback · '+(group==='tcp'?'none listed':src)));
  assert.match(card,/Persistence records and member selection are unknown/);
  assert.equal(card.includes('TLS termination'),!['tcp','http'].includes(group));
  assert.ok(!card.includes('192.0.2.17'));
  if(['combined','waf'].includes(group))assert.doesNotMatch(result,/Configured members/);
  else assert.match(result,/Configured members · 2/);
 }
 assert.deepEqual((await render(example('http-plain'))).panels,[]);
 const rollback=await render(removeAttachments(),{patchRequest:true});
 assert.equal(rollback.initial,'198.51.100.91');
 assert.equal(rollback.panels.length,3);
 assert.match(rollback.panels[1],/No primary or fallback shown/);
 assert.equal(rollback.panels[2],rollback.panels[0]);
 assert.match(rollback.result,/Persistence attachments after modeled rollback/);
});

test('stopped, failed and unbound proposed paths cannot display persistence claims',async()=>{
 const fixture=example('http-fallback');
 for(const flags of [{recordedRejection:true},{rejectionRisk:true}]){
  const {result,status,panels}=await render(fixture,{flags});
  assert.equal(status,'Proposed path unavailable');
  assert.match(result,/Correct it and verify again/);
  assert.deepEqual(panels,[]);
 }
 for(const edit of [tx=>tx.change_report.sha256.proposal='0'.repeat(64),tx=>tx.flow.request.port++,
  tx=>tx.change_report.sha256.baseline='0'.repeat(64)]){
  const {status,panels}=await render(fixture,{edit});
  assert.match(status,/Could not confirm/);
  assert.deepEqual(panels,[]);
 }
 assert.deepEqual((await render(example('http-reverse'))).panels,[]);
 const stopped={...fixture,change:fixture.change.replace(' profiles {',' disabled profiles {')};
 const disabled=await render(stopped,{patchRequest:true});
 assert.match(disabled.result,/listener disabled/);
 assert.deepEqual(disabled.panels,[]);
});

test('both VE inventories suppress the rejected proposals and keep accepted duplicate profiles unresolved',async()=>{
 assert.equal(observations.inputs,sha(JSON.stringify(cases.map(c=>c.sha256))));
 assert.deepEqual(observations.profiles.map(p=>p.modules),profiles);
 for(const [p,profile] of profiles.entries()){
  let blocked=0,duplicate=0;
  for(const {index,module} of cases){
   const id=module.split('/')[1],row=observations.reports[p][index];
   const recordedRejection=row[1]==='MCPD_REJECTED';
   if(id.endsWith('-reverse'))assert.deepEqual(row,[1,'MCPD_REJECTED','01070397']);
   const {status,result,panels}=await render(example(id,profile),{flags:{recordedRejection}});
   if(recordedRejection){
    blocked++;
    assert.equal(status,'Proposed path unavailable',id);
    assert.match(result,/lab VE rejected this exact proposal/);
    assert.deepEqual(panels,[]);
   }else{
    assert.deepEqual(row,[0,'ACCEPTED']);
    assert.doesNotMatch(status,/unavailable|Could not confirm/);
    if(id.endsWith('-duplicate')){
     duplicate++;
     assert.match(panels[0],/settings unresolved/);
     assert.doesNotMatch(panels[0],/Explicit default/);
    }
   }
  }
  assert.equal(blocked,56);
  assert.equal(duplicate,5);
 }
});

test('ambiguous, custom and truncated attachments withhold an unsupported default',async()=>{
 const fixture=example('http-fallback');
 const custom='/Common/untrusted_name';
 for(const patch of [
  {persistence:[cookie,src],default_persistence:null,fallback_persistence:null},
  {persistence:[],default_persistence:null,fallback_persistence:src},
  {persistence:[src],default_persistence:src,fallback_persistence:src}
 ]){
  const {panels:[card]}=await render(fixture,{edit:r=>Object.assign(r.flow.after,patch)});
  assert.match(card,/No unambiguous explicit default|Check the fallback without a primary|also attached as a primary/);
 }
 for(const patch of [
  {persistence:[cookie,cookie]},{persistence:[cookie],default_persistence:src},
  {persistence:[custom],default_persistence:custom},{fallback_persistence:custom},
  {persistence:Array(65).fill(custom)},{warnings:['Some attachment details may be omitted.']}
 ]){
  const {panels:[card]}=await render(fixture,{edit:r=>Object.assign(r.flow.after,patch)});
  assert.match(card,/settings unresolved/);
  assert.doesNotMatch(card,/untrusted_name|Explicit default/);
 }
});

test('36 custom profile examples retain exact attachment names in the model without inferring behavior from a parent',async()=>{
 const session=prefix+'session',client=prefix+'client',child=prefix+'derived';
 const names={
  'custom-cookie':session,'custom-source':client,'custom-fallback':session,'custom-reverse':client,
  'same-name':session,'missing-parent':child,'missing-source':child,
  'wrong-cookie':session,'wrong-source':client,'cookie-chain':child,'source-chain':child,
  'cookie-parent-last':child,'source-parent-last':child,'late-cookie':session,'late-source':client,
  'same-type':session,'same-kind':client,'same-kind-fallback':client
 };
 assert.equal(derived.length,36);
 assert.equal(customObservations.inputs,sha(JSON.stringify(derived.map(c=>c.sha256))));
 assert.deepEqual(customObservations.profiles.map(p=>p.modules),profiles);
 const blocked=[0,0],ambiguous=[0,0];
 for(const {index,module,text} of derived){
  const id=module.split('/')[1],key=id.slice(id.indexOf('-')+1);
  const fixture=example(id);
  assert.equal(fixture.change,text);
  const configured=await audit(fixture);
  const primary=[names[key]];
  if(key==='same-type')primary.push(cookie);
  if(key==='same-kind')primary.push(src);
  const fallback={'custom-fallback':client,'custom-reverse':session,'same-kind-fallback':src}[key]??null;
  assert.deepEqual(configured.persistence,primary,id);
  assert.equal(configured.default_persistence,names[key],id);
  assert.equal(configured.fallback_persistence,fallback,id);
  for(const [p,profile] of profiles.entries()){
   const row=customObservations.reports[p][index];
   const recordedRejection=row[1]==='MCPD_REJECTED';
   const local=example(id,profile);
   const {initial,panels,status,result}=await render(local,{flags:{recordedRejection}});
   assert.equal(initial,'198.51.100.99');
   if(recordedRejection){
    blocked[p]++;
    assert.equal(status,'Proposed path unavailable',id);
    assert.match(result,/lab VE rejected this exact proposal/);
    assert.deepEqual(panels,[]);
   }else{
    assert.deepEqual(row,[0,'ACCEPTED']);
    assert.equal(panels.length,1,id);
    assert.match(panels[0],/Persistence settings unresolved/);
    assert.doesNotMatch(panels[0],/stick91_|Explicit default/);
   }
   if(key==='same-name'){
    const r=await inspect(local,null);
    assert.deepEqual(row,[0,'ACCEPTED']);
    assert.equal(r.status,'PASS',id);
    assert.equal(r.rollback_gate.verified,true);
    assert.equal(r.native_verified,false);
    assert.equal(r.change_report.decision,'BLOCK');
    assert.ok(r.change_report.factors.some(f=>f.code==='PERSIST_AMBIGUOUS_TYPE'&&f.points===80),id);
    const undo=r.generated_rollback.script;
    const steps=undo.trimEnd().split('\n');
    assert.equal(steps[0],'delete ltm virtual '+prefix+'service');
    for(const type of ['cookie','source-addr']){
     assert.ok(steps.indexOf('delete ltm persistence '+type+' '+session)>0);
    }
    const supplied=await inspect({...local,undo});
    assert.equal(supplied.manual_rollback.matches_baseline,true);
    assert.equal(supplied.change_report.decision,'BLOCK');
    assert.equal(supplied.flow.after.cookie_persistence.status,'UNRESOLVED');
    assert.equal(supplied.flow.after.source_group.status,'UNRESOLVED');
    ambiguous[p]++;
   }
  }
 }
 assert.deepEqual(blocked,[21,21]);
 assert.deepEqual(ambiguous,[2,2]);
});

test('paired stock attachments permit removal of the whole new listener only, with traffic blocked',async()=>{
 for(const [p,profile] of profiles.entries()){
  let restored=0,held=0;
  for(const {index,module} of cases){
   const id=module.split('/')[1];
   if(!/-(implicit|duplicate)$/.test(id)||id.startsWith('tcp-'))continue;
   assert.deepEqual(observations.reports[p][index],[0,'ACCEPTED'],id);
   const proposal=example(id,profile);
   const tx=await inspect(proposal,null);
   const flow=await inspect(proposal);
   assert.equal(flow.flow.after.default_persistence,null,id);
   const evidence=await recordedMerge(proposal.base,proposal.change,profile,version,tx);
   assert.ok(evidence.match&&!evidence.eligible&&evidence.blocked,id);
   assert.equal(evidence.record.native,'ACCEPTED',id);
   assert.equal(tx.change_report.decision,'BLOCK',id);
   const access=id.startsWith('access-');
   if(id.startsWith('combined-')||access&&profile!=='apm,ltm'||id.startsWith('waf-')&&profile!=='asm,ltm'){
    assert.equal(tx.status,'REVIEW',id);
    assert.equal(tx.rollback_gate.verified,false,id);
    assert.equal(evidence.comparison.reason,'STRICT_REVIEW',id);
    held++;
    continue;
   }
   assert.equal(evidence.comparison.reason,'RISK_BLOCK',id);
   const code=id.endsWith('-duplicate')?'PERSIST_DUPLICATE_COOKIE':'PERSIST_DEFAULT';
   const undo=tx.generated_rollback.script;
   assert.match(undo,/^delete ltm virtual \/Common\/stick91_service\n/);
   assert.doesNotMatch(undo,/ltm persistence/);
   const manual=await inspect({...proposal,undo},null);
   assert.equal(manual.manual_rollback.matches_baseline,true,id);
   for(const result of [tx,manual]){
    assert.equal(result.status,'PASS',id);
    assert.equal(result.rollback_gate.verified,true,id);
    assert.equal(result.change_report.decision,'BLOCK',id);
    assert.ok(result.change_report.factors.some(f=>f.code===code&&f.points===80),id);
    if(access){
     const hazards=result.change_report.factors.filter(f=>f.points===80);
     assert.deepEqual(hazards.map(f=>f.code),[code],id);
     assert.match(hazards[0].reason,/access policy is empty.*Authentication.*unverified/,id);
    }
   }
   if(access){
    assert.equal(flow.flow.after.access.status,'EMPTY',id);
    assert.equal(flow.flow.after.access.authentication_verified,false,id);
    const lines=undo.trimEnd().split('\n');
    const profileStep=lines.indexOf('delete apm profile access /Common/stick91_access');
    const policyStep=lines.indexOf('delete apm policy access-policy /Common/stick91_ap');
    assert.ok(profileStep>0&&policyStep>profileStep,id);
    for(const [owner,dependency] of [[0,profileStep],[profileStep,policyStep]]){
     const bad=lines.toSpliced(dependency,1);
     bad.splice(owner,0,lines[dependency]);
     const early=await inspect({...proposal,undo:bad.join('\n')},null);
     assert.equal(early.status,'FAIL',id);
     assert.equal(early.manual_rollback.steps[owner].status,'FAILED',id);
     assert.equal(early.rollback_gate.verified,false,id);
    }
   }
   assert.equal(flow.change_report.decision,'BLOCK',id);
   restored++;
  }
  assert.deepEqual([restored,held],[6,4],profile);
 }
});
