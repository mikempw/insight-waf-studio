// The request is synthetic. Configuration attachment, validation-only
// acceptance and live translation are independent questions.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {snatCases} from './rc91-snat-cases.mjs';
import {translationsCases} from './rc91-translations-cases.mjs';
import {snatDraft} from '../public/rc91-snat-builder.mjs';
import {mountFlow} from '../public/rc91-flow.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(read('../public/offline-worker.js'),ctx);
const target='17.5.1.6',profiles=['asm,ltm','apm,ltm'];
const prefix='/Common/snat91_',service=prefix+'service',egress=prefix+'egress';
const first='192.0.2.25',second='192.0.2.26',ipv6='2001:db8:2::25';
const stock=snatCases(),named=translationsCases();
function example(id,profile=profiles[0]){
 const {base,text,request}=snatDraft(id,profile);
 return {base,change:text,request:{...request,protocol:'tcp',vlan:''}};
}
async function inspect({base,change,request,undo},flow=JSON.stringify(request),audit=false){
 ctx.tx=null;
 const data={base,change,mode:undo?9:1,target:undo?target+'\n'+undo:target,strict:true,network:''};
 if(audit)Object.assign(data,{base:change,change:'',mode:3});
 if(flow)data.flow=flow;
 await ctx.onmessage({data});
 const r=ctx.tx;
 assert.ok(r&&!r.error&&!r.applied,r?.error);
 assert.equal(r.strict,true);
 assert.equal(r.native_verified,false);
 if(audit)assert.equal(r.flow.status,'BASELINE');
 else{
  assert.equal(r.change_report.sha256.baseline,sha(base));
  assert.equal(r.change_report.sha256.proposal,sha(change));
  if(undo)assert.equal(r.change_report.sha256.rollback,sha(undo));
 }
 return r;
}
async function baseline(fixture){
 return (await inspect(fixture,undefined,true)).flow.before;
}

test('configured service and translation pools stay distinct across all six listener groups',async()=>{
 const tokens={pool:[first,second],single:[first],late:[first,second],empty:[],
  duplicate:[first,first],domain:[first,first+'%0'],ipv6:[ipv6],mixed:[first,ipv6],
  'unknown-domain':[first+'%777'],invalid:['192.0.2.999']};
 assert.equal(stock.length,108);
 for(const {module,text} of stock){
  const id=module.split('/')[1],[group,...parts]=id.split('-'),key=parts.join('-');
  const draft=example(id);
  assert.equal(draft.change,text);
  const t=await baseline(draft);
  assert.equal(t.virtual,service);
  assert.equal(t.default_pool,prefix+'pool');
  if(group==='combined'||group==='waf'){
   assert.equal(t.outcome,'UNRESOLVED_POLICY');
   assert.equal(t.waf.enforcement_verified,false);
   assert.equal(t.pool,null);
  }else{
   assert.equal(t.pool,prefix+'pool');
   assert.deepEqual(t.members.map(m=>m.address),['192.0.2.81','192.0.2.82']);
  }
  const warnings=t.warnings.join(' ');
  if(Object.hasOwn(tokens,key)){
   assert.deepEqual(t.snat,{type:'snat',pool:egress,addresses:tokens[key]},id);
   if(['domain','duplicate'].includes(key))assert.match(warnings,/Repeated SNAT translation/);
   if(['ipv6','mixed'].includes(key))assert.match(warnings,/address families differ/);
   if(key==='empty')assert.match(warnings,/No SNAT pool addresses/);
   if(key==='unknown-domain')assert.match(warnings,/route domains differ/);
   if(key==='invalid')assert.match(warnings,/Cannot resolve a SNAT member/);
  }else if(key==='missing'){
   assert.deepEqual(t.snat,{type:'snat',pool:prefix+'missing'});
   assert.match(warnings,/Cannot resolve the SNAT pool/);
  }else if(['none','omitted','automap'].includes(key)){
   assert.deepEqual(t.snat,{type:key==='automap'?'automap':'none'});
  }else{
   assert.deepEqual(t.snat,{type:'unknown'},id);
   assert.match(warnings,/translation is unclear/);
  }
 }
});

test('named members can expose configured addresses only when resolution is complete',async()=>{
 assert.equal(named.length,40);
 for(const {module,text} of named){
  const id=module.split('/')[1],key=id.slice(id.indexOf('-')+1);
  const fixture=example(id);
  assert.equal(fixture.change,text);
  const t=await baseline(fixture),s=t.snat;
  assert.equal(s.type,'snat');
  assert.equal(s.pool,egress);
  const members=text.match(/ltm snatpool \S+ \{ members \{ ([^}]+) \}/)[1].split(' ');
  assert.deepEqual(s.addresses,members,id);
  if(['named','named-late','named-enabled','path-reference'].includes(key)){
   assert.deepEqual(s.configured_addresses,[first],id);
  }else if(['named-pair','named-other'].includes(key)){
   assert.deepEqual(s.configured_addresses,[first,second],id);
  }else if(['named-duplicate','named-shared','named-literal','named-disabled','named-missing',
    'named-domain','named-v6','named-invalid'].includes(key)){
   assert.equal(s.configured_addresses,undefined,id);
   assert.ok(t.warnings.some(w=>w.includes('SNAT')),id);
  }
  assert.equal(s.selected_address,undefined);
  assert.equal(s.reachable,undefined);
 }
});

function edit(change,undo,id='http-pool'){
 const fixture=example(id);
 return {...fixture,base:fixture.base+fixture.change,change:change+'\n',undo:undo+'\n'};
}
const vip='ltm virtual '+service+' ',translation='source-address-translation { type ';
const pool='ltm snatpool '+egress+' ';
const rollback='modify '+vip+translation+'snat pool '+egress+' }';
function switchMode(mode,undo=rollback){
 return edit(vip+'{ '+translation+mode+' } }',undo);
}
test('an unchanged backend pool cannot mask a source translation or address-only change',async()=>{
 for(const mode of ['none','automap']){
  for(const undo of [rollback,'modify '+vip+translation+'none }']){
   const r=await inspect(switchMode(mode,undo)),f=r.flow;
   assert.deepEqual(f.changed_fields,['snat']);
   assert.equal(f.pool_changed,false);
   assert.equal(f.before.snat.pool,egress);
   assert.deepEqual(f.after.snat,{type:mode});
   assert.equal(f.rollback.matches_modeled_path,undo===rollback);
   assert.equal(r.manual_rollback.matches_baseline,undo===rollback);
   if(undo!==rollback){
    assert.equal(r.status,'FAIL');
    assert.equal(r.rollback_gate.verified,false);
   }
  }
 }
 for(const prior of [first+' '+second,first]){
  const r=await inspect(edit(pool+'{ members { 192.0.2.27 } }','modify '+pool+'members replace-all-with { '+prior+' }'));
  assert.deepEqual(r.flow.changed_fields,['snat']);
  assert.equal(r.flow.pool_changed,false);
  assert.deepEqual(r.flow.after.snat.addresses,['192.0.2.27']);
  assert.equal(r.flow.rollback.matches_modeled_path,prior!==first);
  assert.equal(r.manual_rollback.matches_baseline,prior!==first);
  if(prior===first)assert.equal(r.status,'FAIL');
 }
 const name='ltm snat-translation '+prefix+'client ';
 for(const prior of [first,second]){
  const r=await inspect(edit(name+'{ address 192.0.2.28 }','modify '+name+'address '+prior,'http-named'));
  const f=r.flow;
  assert.deepEqual(f.changed_fields,['snat']);
  assert.deepEqual(f.after.snat.addresses,f.before.snat.addresses);
  assert.deepEqual(f.before.snat.configured_addresses,[first]);
  assert.deepEqual(f.after.snat.configured_addresses,['192.0.2.28']);
  assert.equal(f.rollback.matches_modeled_path,prior===first);
  assert.equal(r.manual_rollback.matches_baseline,prior===first);
  if(prior!==first)assert.equal(r.status,'FAIL');
 }
});

test('standalone SNAT, malformed settings and a partial address inventory remain uncertain',async()=>{
 const fixture=example('http-none');
 const standalone=await baseline({...fixture,change:fixture.change+
  'ltm snat /Common/other { origins { 192.0.2.0/24 { } } automap }\n'});
 assert.equal(standalone.snat.type,'none');
 assert.match(standalone.warnings.join(' '),/Standalone SNAT selection/);
 for(const body of ['type automap type snat','type none pool /Common/other','type automap unknown value','type unrecognized']){
  const t=await baseline({...fixture,change:fixture.change.replace('type none',body)});
  assert.equal(t.snat.type,'unknown',body);
  assert.match(t.warnings.join(' '),/translation is unclear/);
 }
 const one=example('http-single');
 const addresses=Array.from({length:65},(_,i)=>'192.0.2.'+(i+1));
 const truncated=await baseline({...one,change:one.change.replace(first,addresses.join(' '))});
 assert.deepEqual(truncated.snat.addresses,addresses.slice(0,64));
 assert.match(truncated.warnings.join(' '),/first 64 SNAT addresses/);
});

test('stopped and unmatched listener paths cannot supply translation choices',async()=>{
 const fixture=example('http-pool');
 for(const [field,outcome] of [
  ['disabled','DISABLED'],['reject','REJECT'],['fw-enforced-policy /Common/missing','UNRESOLVED_FIREWALL']
 ]){
  const change=fixture.change.replace(' profiles {',' '+field+' profiles {');
  const t=await baseline({...fixture,change});
  assert.equal(t.outcome,outcome,field);
  assert.equal(t.snat,undefined);
  assert.equal(t.pool,null);
 }
 const unmatched=await baseline({...fixture,request:{...fixture.request,port:8088}});
 assert.equal(unmatched.outcome,'NO_MATCH');
 assert.equal(unmatched.snat,undefined);
});

function node(tag){
 return {tag,children:[],append(...items){this.children.push(...items)},
  replaceChildren(...items){this.children=items},setAttribute(){},add(){}};
}
const children=el=>[el,...el.children.flatMap(children)];
const content=el=>children(el).map(n=>n.textContent).filter(Boolean).join('\n');
async function render(fixture,{flags={},edit}={}){
 const prior={document:globalThis.document,Option:globalThis.Option};
 try{
  globalThis.document={createElement:node};
  globalThis.Option=class{};
  const panel=node('div');
  const find=id=>children(panel).find(n=>n.id==='vFlow'+id);
  const original=await inspect(fixture,null),snapshot=structuredClone(original);
  await mountFlow(panel,{draft:{baseline:fixture.base,proposal:fixture.change},original,current:()=>true,
   inspectFlow:async raw=>{
    const tx=await inspect(fixture,raw);
    assert.equal(tx.forward_status,original.forward_status);
    if(edit)edit(tx);
    return tx;
   },...flags});
  const initial=find('Destination').value;
  if(initial!==fixture.request.destination){
   for(const key of ['Source','Destination','Port','Hostname','Uri'])
    find(key).value=String(fixture.request[key[0].toLowerCase()+key.slice(1)]);
  }
  await find('Run').onclick();
  assert.deepEqual(original,snapshot);
  const status=find('Status').textContent,result=content(find('Result'));
  const cards=children(panel).filter(n=>n.className==='flowSnat');
  find('Source').oninput();
  assert.equal(content(find('Result')),'');
  return {initial,result,status,cards:cards.map(content),open:cards.map(n=>n.open)};
 }finally{
  for(const [k,v] of Object.entries(prior)){
   if(v===undefined)delete globalThis[k];else globalThis[k]=v;
  }
 }
}

test('Automap, none and two-member pools give distinct return checks without predicting a self IP or live translation',async()=>{
 for(const key of ['pool','automap','none','omitted','named','named-pair']){
  const {initial,cards,open}=await render(example('http-'+key));
  assert.equal(initial,'198.51.100.100',key);
  assert.deepEqual(open,[true],key);
  const [card]=cards;
  assert.match(card,/Source address translation/);
  assert.match(card,/Live translation and return-path reachability are unknown/);
  if(key==='automap'){
   assert.match(card,/Mode · Automap/);
   assert.match(card,/No self IP was selected/);
   assert.doesNotMatch(card,/\d+\.\d+\.\d+\.\d+/);
  }else if(['none','omitted'].includes(key)){
   assert.match(card,/Mode · None on this listener/);
   assert.match(card,/standalone SNAT rules/);
   assert.match(card,/replies to the client/);
  }else{
   assert.match(card,/Mode · SNAT pool/);
   assert.ok(card.includes('Pool · '+egress));
   assert.ok(card.includes('Configured addresses · '+(key==='named'?1:2)));
   assert.ok(card.includes(first));
   assert.equal(card.includes(second),key!=='named');
   assert.match(card,/No pool address was selected/);
   assert.doesNotMatch(card,/snat91_client|snat91_second|192\.0\.2\.8[12]/);
  }
 }
 const {initial,cards,open}=await render(switchMode('automap'));
 assert.equal(initial,'198.51.100.91');
 assert.deepEqual(open,[true,true,false]);
 assert.match(cards[0],/Mode · SNAT pool/);
 assert.match(cards[1],/Mode · Automap/);
 assert.match(cards[2],/Source address translation after modeled rollback/);
 assert.ok(cards[2].includes(first+', '+second));
});

test('an uncertain or corrupted translation never displays an invented pool address',async()=>{
 const raw=example('http-pool');
 const name=prefix+'hidden_value';
 for(const snat of [
  {type:'automap',pool:egress},{type:'none',addresses:[first]},
  {type:'invalid'},{type:'snat',pool:egress},{type:'snat',pool:egress,addresses:[]},
  {type:'snat',pool:egress,addresses:[name]},
  {type:'snat',pool:egress,addresses:[name,name],configured_addresses:[first]},
  {type:'snat',pool:egress,addresses:[name],configured_addresses:[name]},
  {type:'snat',pool:egress,addresses:[name,first],configured_addresses:[first,second]},
  {type:'snat',pool:egress,addresses:[name,second+'%1'],configured_addresses:[first,second]},
  {type:'snat',pool:egress,addresses:[first,'192.0.2.999']},
  {type:'snat',pool:egress,addresses:['2001:db8:::5']},
  {type:'snat',pool:egress,addresses:[first+'%999999']},
  {type:'snat',pool:egress,addresses:Array(65).fill(first)}
 ]){
  const {cards:[card]}=await render(raw,{edit:r=>r.flow.after.snat=snat});
  assert.match(card,/Translation unresolved/);
  assert.doesNotMatch(card,/Configured addresses|hidden_value|192\.0\.2\./);
 }
 for(const edit of [tx=>tx.flow.request.source='192.0.2.222',tx=>tx.change_report.sha256.proposal='0'.repeat(64)]){
  const {cards,status}=await render(raw,{edit});
  assert.deepEqual(cards,[]);
  assert.match(status,/Could not confirm/);
 }
 for(const flags of [{recordedRejection:true},{rejectionRisk:true}]){
  const {cards,status}=await render(raw,{flags});
  assert.deepEqual(cards,[]);
  assert.equal(status,'Proposed path unavailable');
 }
 const full=Array.from({length:64},(_,i)=>'192.0.2.'+(i+1));
 const draw=async truncated=>render(raw,{edit:r=>{
  r.flow.after.snat.addresses=full;
  if(truncated)r.flow.after.warnings.push('Only the first 64 SNAT addresses are shown.');
 }});
 assert.match((await draw(false)).cards[0],/Remaining addresses · 56/);
 assert.match((await draw(true)).cards[0],/Check the complete SNAT pool inventory/);
});

async function compareRecorded(part,cases){
 const receipt=JSON.parse(read('./rc91-ve-matrix-'+part+'.json'));
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 assert.equal(receipt.inputs,sha(JSON.stringify(cases.map(c=>c.sha256))));
 assert.equal(receipt.serviceRecoveryVerified,false);
 const counts={blocked:0,accepted:0,unresolved:0,family:0};
 for(const [p,profile] of profiles.entries())for(const {index,module} of cases){
  const id=module.split('/')[1],key=id.slice(id.indexOf('-')+1);
  const fixture=example(id,profile),row=receipt.reports[p][index];
  const recordedRejection=row[1]!=='ACCEPTED';
  const {initial,status,result,cards,open}=await render(fixture,{flags:{recordedRejection}});
  assert.equal(initial,fixture.request.destination,id);
  if(recordedRejection){
   assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(row[1]),id);
   assert.equal(status,'Proposed path unavailable',id);
   assert.match(result,/lab VE rejected this exact proposal/);
   assert.deepEqual(cards,[]);
   if(key==='named-shared'||key==='named-domain'){
    const [finding,code]=key==='named-shared'?['SNAT_TRANSLATION_DUPLICATE','0107176c']:['UNKNOWN_RD','01070973'];
    assert.deepEqual(row,[1,'MCPD_REJECTED',code],id);
    const tx=await inspect(fixture,null);
    assert.deepEqual([tx.forward_status,tx.status,tx.rollback_gate.verified],['FAIL','FAIL',false],id);
    assert.ok(tx.findings.some(f=>f.code===finding&&f.level==='FAIL'&&f.message.includes('('+code+')')),id);
   }
   counts.blocked++;
   continue;
  }
  assert.deepEqual(row,[0,'ACCEPTED'],id);
  assert.deepEqual(open,[true],id);
  const [card]=cards;
  assert.match(card,/Live translation and return-path reachability are unknown/);
  counts.accepted++;
  if(['auto-pool','none-pool','pool-only','duplicate','named-disabled','named-duplicate','named-v6'].includes(key)){
   assert.match(card,/Translation unresolved/,id);
   assert.doesNotMatch(card,/Configured addresses|Mode · Automap|Mode · None/);
   assert.ok(!card.includes(first)&&!card.includes(ipv6));
   const strict=await inspect(fixture,null);
   const reversible=/^(?:http|tcp|https)-/.test(id)||id.startsWith('waf-')&&profile==='asm,ltm'||
    id.startsWith('access-')&&profile==='apm,ltm';
   assert.equal(strict.status,reversible?'PASS':'REVIEW',id);
   assert.equal(strict.rollback_gate.verified,reversible,id);
   assert.equal(strict.change_report.decision,'BLOCK',id);
   if(reversible)assert.ok(strict.change_report.factors.some(f=>f.code.startsWith('SNAT')),id);
   counts.unresolved++;
  }else if(part==='translations'){
   const pair=['named-pair','named-other'].includes(key);
   assert.ok(card.includes('Configured addresses · '+(pair?2:1)),id);
   assert.ok(card.includes(first),id);
   assert.equal(card.includes(second),pair,id);
   assert.doesNotMatch(card,/snat91_client|snat91_second/);
  }
  if(['ipv6','mixed','named-v6'].includes(key)){
   assert.equal(card.includes(ipv6),key!=='named-v6',id);
   assert.match(result,/SNAT and listener address families differ/);
   assert.match(status,/uncertain/);
   counts.family++;
  }
 }
 return counts;
}

test('the stock VE comparisons distinguish parser acceptance from ambiguous translation and family warnings',async()=>{
 const totals=await compareRecorded('snat',stock);
 assert.deepEqual(totals,{blocked:72,accepted:144,unresolved:48,family:24});
});

test('the paired named controls withhold rejected, disabled, repeated and family-mismatched translation choices',async()=>{
 const totals=await compareRecorded('translations',named);
 assert.deepEqual(totals,{blocked:24,accepted:56,unresolved:12,family:4});
});
