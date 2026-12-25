import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {trafficEvidence} from '../public/qualification.mjs';
import {trafficCoverage} from '../scripts/rc91-traffic-coverage.mjs';

const report=trafficCoverage();
const raw=path=>readFileSync(new URL('../'+path,import.meta.url),'utf8');
const rows=(source)=>report.records.filter(r=>r.source==='test/'+source+'.json');
const at=(source,path)=>rows(source).find(r=>r.path===path).measurements;

test('traffic totals track receipt entries, with a unique location for each observation',()=>{
 assert.deepEqual(report.totals,{receipts:12,records:31,outcomes:{
  observed:20,failed:1,diagnostic:1,recoveredFailure:7,interrupted:1,held:1
 }});
 const locations=new Set();
 for(const {file,lfSha256,build} of report.sources){
  assert.match(lfSha256,/^[a-f0-9]{64}$/);
  assert.equal(build,/rc(30|32)-/.test(file)?null:'17.5.1.6/0.0.25');
  const capture=JSON.parse(raw(file));
  const matches=report.records.filter(r=>r.source===file);
  assert.ok(matches.length);
  for(const r of matches){
   if(r.path!=='$')assert.ok(r.path.split('.').reduce((d,k)=>d[k],capture));
   locations.add(file+'#'+r.path);
  }
 }
 assert.equal(locations.size,31);
});

test('only one historical fixture links to the paired validation and no customer configuration is qualified',()=>{
 const b=report.binding;
 assert.equal(b.rc29FixtureSha256,'421161c7b732efc459d71ee0ef3356c44b7049f6455d45a91f98bff7ea0e2b31');
 assert.equal(b.completeBaselineAndChangeBindings,0);
 assert.equal(b.pairedRc91ValidationLinks,1);
 assert.equal(b.pairedCommandTranscripts,2);
 assert.equal(b.matchedHistoricalRecords,2);
 assert.equal(b.links.length,1);
 const [link]=b.links;
 assert.equal(link.fixtureFile,'test/rc29-traffic.json');
 assert.equal(link.fixtureSha256,b.rc29FixtureSha256);
 assert.equal(link.receiptFile,'test/rc91-ve-http.json');
 assert.equal(link.receiptSha256,createHash('sha256').update(raw(link.receiptFile).replaceAll('\r\n','\n')).digest('hex'));
 assert.deepEqual(link.profiles,[{profile:'asm,ltm',path:'runs.0'},{profile:'apm,ltm',path:'runs.1'}]);
 assert.deepEqual(link.transcripts.map(({id,count})=>[id,count]),[['forward',8],['combined',16]]);
 assert.deepEqual(link.transcripts.map(({bucket,code})=>[bucket,code]),[['A',null],['R','01070061:3']]);
 assert.equal(link.validationOnly,true);
 assert.equal(link.unchanged,true);
 for(const flag of ['trafficVerified','rollbackVerified','baselineVerified'])assert.equal(link[flag],false);
 assert.equal(b.proposalVerified,false);
 assert.equal(b.rollbackVerifiedForCustomer,false);
 assert.equal(b.deploymentEnabled,false);
 assert.equal(rows('rc29-traffic').length,2);
 for(const row of rows('rc29-traffic')){
  assert.deepEqual(row.measurements.outage,[0,8,0]);
  assert.doesNotMatch(row.scope,/ASM|APM/);
 }
});

test('multi-module controls distinguish intended blocks from backend successes',()=>{
 assert.deepEqual(at('rc30-asm-traffic','$'),{forwardedGet:2,blockedQaTestWithHttp200:1});
 assert.deepEqual(at('rc30-combined-traffic','combined'),{dnsAnswers:8,httpsRequests:24,certificateTrustChecked:false});
 assert.deepEqual(at('rc30-firewall-traffic','combined').enforced,[2,0]);
 assert.deepEqual(rows('rc30-ltm-traffic').map(r=>r.measurements.requests),[24,48,24]);
 assert.deepEqual(at('rc41-sites','$').answersBySite,[{4:8},{5:8},{4:8}]);
 const {phases}=at('rc42-enforcement','$');
 assert.deepEqual(phases.map(p=>p.restricted),[3,3,0,3]);
 assert.deepEqual(phases.map(p=>p.dns),[8,8,8,8]);
 assert.ok(phases.every(p=>p.blocked===1&&p.originBad===0));
});

test('priority measurements retain the failed IPv6 trial, diagnostics and final convergence',()=>{
 assert.deepEqual(rows('rc32-traffic').map(r=>r.outcome),['observed','failed','diagnostic','observed']);
 assert.equal(at('rc32-traffic','ipv6Initial').failedAtSeconds,18);
 assert.deepEqual(at('rc32-traffic','ipv6Initial').rounds.at(-1),{A:6,B:2});
 assert.deepEqual(at('rc32-traffic','ipv6').rounds.slice(-2),[{A:8},{A:8}]);
});

test('fault injection, unmeasured phases and the canary recovery stay separate',()=>{
 assert.deepEqual(at('rc49-traffic','1').rounds.CHANGED,[{X:8},{X:8}]);
 assert.deepEqual(at('rc49-traffic','1').rounds.REVERTED,[{A:8},{A:8}]);
 assert.equal(at('rc50-live','single.2').probes.changed,undefined);
 assert.deepEqual(rows('rc50-live').slice(-2).map(r=>r.outcome),['recoveredFailure','recoveredFailure']);
 assert.deepEqual(at('rc50-live','pair.1.devices.0').probes.changed,{B:16});
 assert.deepEqual(at('rc50-live','pair.1.devices.1').probes.changed,{X:16});
});

test('successful planned HA traffic does not mask the interruption or the controller hold',()=>{
 assert.deepEqual(at('rc51-live','steps').probes,{before:{A:16},changed:{B:16},switched:{B:16},restored:{A:16}});
 assert.deepEqual(at('rc52-live','ha').duringPause,{X:5,B:27});
 assert.deepEqual(at('rc52-live','ha').resumeRoles,['active','active']);
 assert.equal(at('rc52-live','crash.rows.0').result,'QUARANTINED');
 assert.deepEqual(rows('rc52-live').map(r=>r.outcome),['recoveredFailure','recoveredFailure','observed','interrupted','held']);
});

test('accept either checkout newline convention and refuse edited or swapped traffic evidence',()=>{
 assert.deepEqual(trafficCoverage(f=>raw(f).replace(/\r?\n/g,'\r\n')),report);
 assert.throws(()=>trafficCoverage(f=>raw(f).replace('XXXXXBBBB','BBBBBBBBB')),/Unreviewed traffic receipt test\/rc52-live/);
 assert.throws(()=>trafficCoverage(f=>raw(f.replace('rc51-live','rc52-live'))),/Unreviewed traffic receipt test\/rc51-live/);
 assert.throws(()=>trafficCoverage(f=>raw(f).replace('"proposalVerified": false','"proposalVerified": true')),/Unreviewed traffic receipt/);
 assert.throws(()=>trafficCoverage(f=>f==='test/rc91-ve-http.json'?raw(f)+' ':raw(f)));
 assert.throws(()=>trafficCoverage(f=>raw(f.replace('rc91-ve-http','rc91-ve-order'))));
});

test('the read-only Qualification archive is bound to the full audited receipt set',()=>{
 const prior=globalThis.document;
 globalThis.document={createElement:tag=>({
  tag,children:[],setAttribute(k,v){this[k]=v},append(...nodes){this.children.push(...nodes)}
 })};
 let panel;
 try{panel=trafficEvidence()}
 finally{if(prior===undefined)delete globalThis.document;else globalThis.document=prior}
 assert.equal(panel.id,'vTraffic');
 assert.equal(panel['data-traffic-sha256'],createHash('sha256').update(JSON.stringify(report)).digest('hex'));
 const groups=panel.children.filter(e=>e.tag==='details');
 const header=panel.children.filter(e=>e.tag!=='details').map(e=>e.textContent).join(' ');
 const {outcomes:o}=report.totals;
 assert.ok(header.includes(report.totals.records+' lab records'));
 assert.ok(header.includes(report.totals.receipts+' files'));
 assert.ok(header.includes(o.observed+' expected outcomes, '+o.recoveredFailure+' recoveries after faults, '+
  o.failed+' failure, '+o.diagnostic+' diagnostic run, '+o.interrupted+' interruption and '+o.held+' quarantine'));
 assert.match(header,/MCPD checks configuration.*separate lab probes measured traffic through TMM/);
 assert.match(header,/cannot verify your draft, rollback or deployment/);
 assert.deepEqual(groups.map(g=>g['data-traffic-source']).sort(),report.sources.map(s=>s.file).sort());
 const observations={};
 for(const group of groups){
  const name=group['data-traffic-source'];
  const {build}=report.sources.find(r=>r.file===name);
  const count=report.records.filter(r=>r.source===name).length;
  const version=build?'TMOS '+build.replace('/',' build '):'Build absent from this file';
  assert.ok(group.children.every(e=>['summary','p','small'].includes(e.tag)));
  assert.equal(group.children.at(-1).textContent,name+' · '+count+(count===1?' record':' records')+' · '+version);
  observations[name.slice(5,-5)]=group.children.map(n=>n.textContent).join(' ');
 }
 const samples=observations;
 assert.ok(samples['rc29-traffic'].includes('all '+at('rc29-traffic','runs.0').outage[1]+' requests reached origin B'));
 assert.match(samples['rc29-traffic'],/one HTTP fixture by command hash.*accepted the same 8 creation commands.*rejected the separate 16-command batch.*01070061:3/);
 assert.match(samples['rc29-traffic'],/validation only.*lacks the full starting configuration.*sent no HTTP requests/);
 assert.ok(samples['rc29-traffic'].includes(report.binding.links[0].receiptFile));
 for(const [name,text] of Object.entries(samples)){
  if(name!=='rc29-traffic')assert.ok(!text.includes(report.binding.links[0].receiptFile));
 }
 for(const key of ['fast','source']){
  assert.ok(samples['rc30-ltm-traffic'].includes(at('rc30-ltm-traffic',key).requests+' requests'));
 }
 assert.ok(samples['rc32-traffic'].includes('IPv6 recovery failed at '+at('rc32-traffic','ipv6Initial').failedAtSeconds+' seconds'));
 const dns=at('rc30-combined-traffic','combined');
 assert.ok(samples['rc30-combined-traffic'].includes(dns.dnsAnswers+' A answers'));
 assert.ok(samples['rc30-combined-traffic'].includes(dns.httpsRequests+' HTTPS requests'));
 assert.match(samples['rc30-combined-traffic'],/did not check certificate trust/);
 assert.match(samples['rc41-sites'],/8 answers for the primary site, 8 for the alternate/);
 assert.match(samples['rc30-asm-traffic'],/ASM blocked QATEST.*block page returned HTTP 200/);
 assert.match(samples['rc30-firewall-traffic'],/blocked all 3.*2 HTTP requests per source/);
 assert.match(samples['rc42-enforcement'],/3 while staged, none while enforced and 3 after removal/);
 const errors=at('rc49-traffic','1').rounds.CHANGED.reduce((n,r)=>n+r.X,0);
 assert.ok(samples['rc49-traffic'].includes(errors+' HTTP 503 responses'));
 assert.match(samples['rc50-live'],/healthy canary also reverted.*only baseline and restored probes/);
 assert.match(samples['rc51-live'],/cannot demonstrate established session continuity/);
 const {X,B}=at('rc52-live','ha').duringPause;
 assert.ok(samples['rc52-live'].includes(X+' of '+(X+B)+' requests failed and '+B+' reached B'));
 assert.match(samples['rc52-live'],/briefly reported active.*ended in quarantine/);
});
