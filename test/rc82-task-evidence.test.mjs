import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import corpus from '../public/qualification-data.mjs';
import {taskEvidence} from '../public/task-evidence.mjs';
import {catalog} from '../public/change-wizard.mjs';

// Preserve the initial planning-only population independently of later
// contract upgrades. The 67th case came from provisioning discovery.
const original = {
 ltm:['TLS profile','iRule'],
 asm:['Policy attachment','Signature settings'],
 apm:['Access profile','Access policy','AAA server','Per-request policy'],
 gtm:['Wide IP','DNS pool','Data center','DNS listener'],
 afm:['Firewall policy','Rule list','Address list','DoS profile'],
 net:['VLAN','Route domain','Static route'],
 sys:['DNS resolvers','NTP','Logging','Provisioning','Management settings'],
 cm:['Device group','Traffic group','Config sync','Failover'],
 auth:['User role','Authentication provider','Partition'],
 sslo:['Topology','Service chain','Security policy'],
 pem:['Enforcement policy','Subscriber profile'],
 cgnat:['LSN pool','Translation settings'],
 avr:['Analytics profile','Reporting settings'],
 irules:['Rule reference','Rule attachment'],
 ilx:['Workspace','Plugin'],
 lc:['Link','Inbound load balancing'],
 swg:['Access profile','URL filter'],
 urldb:['Category','Database settings'],
 fps:['Protection profile','Alert settings'],
 vcmp:['Guest','Resource allocation'],
 security:['Logging profile','Bot defense','DoS protection'],
 analytics:['Statistics','Telemetry export'],
 'ltm-dns':['DNS profile','Cache','Resolver'],
 'sys-file':['Certificate reference','Chain reference'],
 app:['Application service','Template'],
 dos:['Configuration change']
};
const keys=Object.entries(original).flatMap(([module,tasks])=>tasks.map(task=>[module,task]));
const records=keys.map(args=>taskEvidence(...args));
const read=name=>JSON.parse(readFileSync(new URL('./'+name,import.meta.url)));

test('all RC.81 holds have scoped guidance without authorizing a draft',()=>{
 assert.equal(keys.length,67);
 assert.equal(new Set(keys.map(x=>x.join('/'))).size,67);
 for(const [i,[module,task]] of keys.entries()){
  if(module!=='dos')assert.ok(catalog.some(([key,,...tasks])=>key===module&&tasks.includes(task)));
  const entry=records[i];
  assert.ok(entry,module+'/'+task);
  assert.ok(Object.isFrozen(entry));
  assert.deepEqual(Object.keys(entry).sort(),['modules','next','scope','source','status','summary']);
  assert.ok(entry.next.length>35);
  assert.doesNotMatch(JSON.stringify(entry),/https?:|PRIVATE KEY|[a-f0-9]{64}|@[a-z]+|(?:192\.168|10\.0)\.\d+\.\d+/i);
  if(entry.scope==='missing'){
   assert.equal(entry.status,'MISSING');
   assert.equal(entry.source,null);
   assert.equal(entry.modules,null);
   assert.match(entry.summary,/No matching lab result/);
  }else{
   assert.match(entry.summary,/unverified/);
   assert.ok(entry.summary.includes(entry.source));
   if(entry.scope==='related')assert.match(entry.summary,/Related historical example/);
  }
 }
 for(const [module,task] of [['ltm','Create pool'],['asm','WAF policy'],['apm','AAA'],['__proto__','constructor'],['other','Configuration change'],['asm/Policy','attachment'],['net',null]])
  assert.equal(taskEvidence(module,task),null);
 assert.notEqual(taskEvidence('apm','Access profile'),taskEvidence('swg','Access profile'));
 assert.equal(records.filter(x=>x.scope==='related').length,14);
 assert.equal(records.filter(x=>x.scope==='missing').length,20);
 assert.equal(records.filter(x=>x.scope==='fixture').length,33);
});

test('historical references match unique rows, TMOS builds, provisioning and outcomes',()=>{
 for(const {source,status,modules,summary} of records){
  if(!source||source==='rc52-live.json / ha')continue;
  const matches=corpus.rows.filter(row=>row.sources.some(s=>s[1]===source));
  assert.equal(matches.length,1,source);
  const [row]=matches;
  assert.equal(row.version,'17.5.1.6');
  assert.equal(row.build,'0.0.25');
  assert.equal(row.modules,modules,source);
  assert.equal(row.status,status,source);
  assert.ok(summary.includes(row.modules));
  assert.ok(summary.includes(row.version+' build '+row.build));
 }
 const historical=read('rc52-live.json').ha;
 for(const name of ['Failover','Config sync']){
  const row=taskEvidence('cm',name);
  assert.equal(row.source,'rc52-live.json / ha');
  assert.equal(row.modules,historical.modules);
  assert.equal(row.status,'HOLD');
  assert.equal(historical.duringPause.length,32);
  assert.equal(historical.duringPause.split('X').length-1,5);
  assert.deepEqual(historical.resumeRoles,['active','active']);
 }
});

test('invalid syntax, discarded remedies, persistent workspace and hardware retain specific caveats',()=>{
 for(const [module,task,file] of [['afm','Address list','rc29-afm'],['gtm','DNS listener','rc29-dns-transaction']]){
  const row=taskEvidence(module,task),proof=read(file+'.json');
  assert.equal(row.status,'SYNTAX_REJECTED');
  const original=corpus.rows.find(r=>r.sources.some(s=>s[1]===row.source));
  assert.ok(original.remedies.some(r=>r.kind==='DISCARDED'&&r.reference.startsWith(file+' / ')));
  assert.equal(proof.result,'OBSERVED');
  assert.equal(proof.mode,'transaction-validate-only');
  assert.equal(proof.version,'17.5.1.6');
  assert.equal(proof.build,'0.0.25');
  assert.equal(proof.discarded,true);
  assert.equal(proof.unchanged,true);
  assert.equal(proof.proposalVerified,false);
  assert.match(row.summary,/rejected.*discarded/);
 }
 for(const task of original.ilx){
  assert.equal(taskEvidence('ilx',task).status,'INCONCLUSIVE');
  assert.match(taskEvidence('ilx',task).next,/replay disabled/);
 }
 for(const task of original.vcmp)assert.match(taskEvidence('vcmp',task).next,/compatible vCMP host/);
 for(const task of original.sslo){
  assert.equal(taskEvidence('sslo',task).scope,'related');
  assert.match(taskEvidence('sslo',task).summary,/already provisioned/);
 }
});
