// Freeze the independent pre-run inputs and forecasts. No device responses,
// present-day worker predictions or eligibility decisions are derived here.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {prepareFull,selectCases,parseCorpus} from './ve-corpus.mjs';
import {contextCases} from './rc91-contexts.mjs';
import {linkCases} from './rc91-links.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
await prepareFull();
const select=(part,profile='asm')=>selectCases('rc88-full-'+profile+'-'+part);
const catalog=Array.from({length:7},(_,i)=>select(i)).flat();
const references=select('stacks').filter(row=>row.index%2===0);
const links=linkCases(catalog),contexts=contextCases(catalog);
const masks=Array.from({length:32},(_,mask)=>['ltm','tls',...['asm','apm','afm','gtm','net']
 .filter((_,i)=>mask&(1<<i))].join('+'));

for(const [part,build,rows,pin,branches] of [
 ['links',linkCases,links,'216ea9e1dcbf337c15e047fbbb315979930920f41ebc2c8cebe3e2b24d97263d',{PA:4,RA:28,RR:208}],
 ['contexts',contextCases,contexts,'ac396f4b4bccd74a5c844040d1cfc96c0068e6fb5153f0a21e951e7d74f5b8fb',
  {PA:41,RA:158,RR:24,'R?':16,FR:1}]
]){
 test(part+' pre-run plan pins the ordered declarations and both original profile forecasts',()=>{
  const raw=readFileSync(new URL('./rc91-'+part+'-plan.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(sha(raw),pin);
  const plan=JSON.parse(raw);
  assert.equal(plan.strict,'9a69f006c99abc23568a822b924bc6c184aee51f3da66200680aeefaf76b769a');
  assert.equal(plan.worker,'1da4797b862197bc812f632cfa8713f39f2447d69040dceab6ab74d3cdf8511f');
  assert.deepEqual(plan.profiles,['asm,ltm','apm,ltm']);
  assert.equal(plan.results.length,1);
  const [result]=plan.results;
  assert.equal(result.part,part);
  assert.equal(result.inputs,sha(JSON.stringify(rows.map(r=>r.sha256))));
  assert.equal(result.rows.length,2);
  assert.deepEqual(result.rows[0],result.rows[1]);
  const {strict,forecast}=result.rows[0],counts={};
  assert.equal(strict.length,240);
  assert.equal(forecast.length,240);
  for(const {index,module} of rows){
   const key=strict[index]+forecast[index];
   counts[key]=(counts[key]??0)+1;
   if(part==='links')assert.equal(forecast[index],module.endsWith('/forward')?'A':'R');
  }
  assert.deepEqual(counts,branches);
 });

 test(part+' accepts only pinned source declarations and bounded, render-safe fixture text',()=>{
  assert.equal(rows.length,240);
  assert.ok(Object.isFrozen(rows));
  assert.equal(new Set(rows.map(r=>r.sha256)).size,240);
  assert.throws(()=>build(catalog,{}));
  assert.throws(()=>build([]));
  for(const index of [101,611,776]){
   const text=catalog[index].text+'ltm pool /Common/extra { }\n';
   assert.throws(()=>build(catalog.with(index,{index,text,sha256:sha(text)})));
  }
  for(const [i,r] of rows.entries()){
   assert.ok(Object.isFrozen(r));
   assert.equal(r.index,i);
   assert.equal(sha(r.text),r.sha256);
   assert.match(r.module,/^[a-z0-9+: /-]+$/);
   assert.ok(r.text.length<=4096&&r.text.endsWith('\n'));
   assert.match(r.text,/^[A-Za-z0-9_./:{} \n-]+$/);
   assert.doesNotMatch(r.text,/\b(?:password|credential|secret|provision|vcmp|ilx|load|save|submit|exec|create|modify|delete)\b(?!-balancing-mode)|ltm rule/i);
   const lines=r.text.slice(0,-1).split('\n');
   assert.equal(lines.filter(line=>line.startsWith('ltm virtual ')).length,1);
   assert.equal(new Set(lines.map(line=>line.split(' {')[0])).size,lines.length);
   for(const line of lines)assert.match(line,/^(?:ltm |net vlan |asm policy |apm |security firewall |gtm ).* \}$/);
  }
 });

 test(part+' pairs exactly the same bytes on each profile and refuses ambiguous parser inputs',()=>{
  // Synthetic INCONCLUSIVE rows exercise the parser only.
  const lines=rows.map(r=>r.sha256+' 1 INCONCLUSIVE');
  const transcript=items=>items.join('\n')+'\nUNCHANGED\n';
  for(const profile of ['asm','apm']){
   const key='rc88-full-'+profile+'-'+part;
   assert.deepEqual(selectCases(key),rows);
   assert.throws(()=>selectCases(key+'-extra'));
   const result=parseCorpus(transcript(lines),key);
   assert.deepEqual(result.provisioned,[profile,'ltm']);
   assert.equal(result.proposalVerified,false);
   assert.deepEqual(result.rows,rows.map(({index,module,sha256})=>({
    index,module,sha256,exit:1,status:'INCONCLUSIVE',codes:[]
   })));
   assert.throws(()=>parseCorpus(lines.join('\n'),key),/Incomplete capture/);
   assert.throws(()=>parseCorpus(transcript(lines.with(0,lines[1])),key),/Invalid observation/);
   for(const warning of ['MONITOR_WARNING','APM_LOG_WARNING'])
    assert.throws(()=>parseCorpus(transcript(lines.with(0,rows[0].sha256+' 0 '+warning)),key),/Unexpected .* warning/);
  }
  assert.throws(()=>select(part,'ltm'));
 });
}

test('all 32 service masks have exactly the applicable missing links, each changing only one token',()=>{
 assert.deepEqual(references.map(r=>r.module),masks);
 const faults=[
  ['tls','server-profile','st91_guard_tls'],['tls','tls-parent','serverssl'],['ltm','monitor','https'],
  ['asm','asm-action','st91_guard'],['asm','ltm-policy','st91_enforce'],
  ['apm','apm-policy','st91_ap'],['apm','apm-profile','st91_access'],
  ['afm','firewall','st91_edge'],['gtm','dns-pool','st91_dnspool'],['net','vlan','st91_vlan']
 ];
 let index=0;
 for(const {module,text} of references){
  const ref=links[index++];
  assert.equal(ref.module,module+'/forward');
  assert.equal(ref.text,text);
  for(const [family,id,original] of faults){
   if(!module.split('+').includes(family))continue;
   const probe=links[index++];
   assert.equal(probe.module,module+'/'+id);
   assert.equal(probe.text.split('/Common/st91_gap').length,2);
   assert.equal(probe.text.replace('/Common/st91_gap','/Common/'+original),text);
   // The declaration must still exist. Only its use should be broken.
   assert.doesNotMatch(probe.text,/^[^{}\n]+ \/Common\/st91_gap \{/m);
  }
 }
 assert.equal(index,links.length);
});

test('each context group isolates four side changes and one HTTP removal without cookie persistence',()=>{
 assert.equal(new Set([...links,...contexts].map(r=>r.sha256)).size,480);
 for(const [i,module] of masks.entries()){
  const group=contexts.slice(i*7,(i+1)*7);
  assert.deepEqual(group.map(r=>r.module),['forward','tcp-clientside','tcp-serverside','http-clientside',
   'http-serverside','web-http','web-no-http'].map(id=>module+'/'+id));
  const base=group[0].text;
  assert.equal(base.replaceAll('/Common/ctx91_','/Common/st91_'),references[i].text);
  for(const probe of group.slice(1,5)){
   const [profile,side]=probe.module.split('/')[1].split('-');
   const name='/Common/'+profile;
   assert.equal(probe.text.replace(name+' { context '+side+' }',name+' { }'),base);
  }
  const withHttp=group[5].text,without=group[6].text;
  assert.equal(withHttp.split('/Common/websecurity { }').length,2);
  assert.doesNotMatch(withHttp,/persist |\/Common\/cookie /);
  assert.equal(withHttp.replace(' /Common/http { }',''),without);
  assert.doesNotMatch(without,/\/Common\/http /);
  const stripped=base.replace(' persist { /Common/cookie { default yes } }','');
  if(module.split('+').includes('asm'))assert.equal(withHttp,stripped);
  else assert.equal(withHttp.replace(' /Common/websecurity { }',''),stripped);
 }
});

test('16 isolated listener probes exercise context and TLS variants without other service dependencies',()=>{
 const bundles=[
  'tcp:all','tcp:clientside','tcp:serverside','tcp http','tcp:all http:all',
  'tcp:all http:clientside','tcp:all http:serverside','tcp:clientside http:all','tcp:serverside http:all',
  'websecurity','tcp websecurity','tcp clientssl:clientside websecurity','tcp serverssl:serverside websecurity',
  'tcp clientssl:clientside serverssl:serverside websecurity',
  'tcp http clientssl:clientside serverssl:serverside websecurity','http websecurity'
 ];
 const listeners=contexts.slice(224);
 assert.deepEqual(listeners.map(r=>r.module),bundles.map(b=>'listener/'+b));
 for(const [i,{text}] of listeners.entries()){
  const profiles=[];
  const shell=text.replace(/\/Common\/([a-z]+) \{ (?:context ([a-z]+) )?\}/g,(_,name,side)=>{
   profiles.push(side?name+':'+side:name);
   return '';
  }).replace(/ +/g,' ');
  assert.equal(shell,'ltm virtual /Common/ctx91_listener { destination /Common/198.51.100.96:443 ip-protocol tcp profiles { } }\n');
  assert.equal(profiles.join(' '),bundles[i]);
 }
});
