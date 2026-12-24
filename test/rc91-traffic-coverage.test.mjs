import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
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

test('historical digests and recorded recovery confer no paired or customer qualification',()=>{
 const b=report.binding;
 assert.equal(b.rc29FixtureSha256,'421161c7b732efc459d71ee0ef3356c44b7049f6455d45a91f98bff7ea0e2b31');
 assert.equal(b.completeBaselineAndChangeBindings,0);
 assert.equal(b.pairedRc91ValidationLinks,0);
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
});
