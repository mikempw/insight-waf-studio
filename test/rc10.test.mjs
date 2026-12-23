import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,readFileSync,writeFileSync,rmSync,mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {allowed} from '../access.mjs';
import {registration} from '../public/setup.mjs';
import {initialize} from '../initialize.mjs';
import {scan,feed,dashboard,lookup} from '../vulnerabilities.mjs';

const template=JSON.parse(readFileSync('replay/examples/live.config.json'));
const owner='f'.repeat(32);
const settings={
  src:'192.0.2.11',srcDNS:'src.example.test',virtual:'/Common/source',pool:'/Common/backend',
  sourceIP:'198.18.255.2',sourceVlan:'/Common/internal',sourceSelf:'/Common/self',
  ve:'192.0.2.21',veDNS:'ve.example.test',hostname:'ve.example.test',vip:'192.0.2.22',app:'app.example.test',
  veVirtual:'/Common/replay',veIP:'198.18.255.3',replayVlan:'/Common/external',veVlan:'/Common/internal',veSelf:'/Common/self',
  platform:'Kubernetes',controller:'192.0.2.10',worker:'192.0.2.12',receiver:'receiver.example.test',ui:'lab-waf-replay.insight.svc',
  capturePin:'a'.repeat(64),vePin:'b'.repeat(64),sourceCA:'/Common/ca.crt',sourceCert:'/Common/src.crt',sourceKey:'/Common/src.key',
  paths:'/orders',rules:'',peak:'100',budget:'10',sample:'1',days:'3'
};
for(const key of ['worker_ca','vip_cert','vip_key','controller_ca','sandbox_cert','sandbox_key'])
  settings[key]=template.sandbox.provisioning[key];

test('pair registration pins the standby and requires a separate exclusive window',()=>{
  const v={...settings,pair:true,activeName:'east',peerName:'west',peerIP:'192.0.2.30',peerDNS:'peer.example.test',
    trafficGroup:'/Common/tg',group:'/Common/group',appVIP:'192.0.2.80',privacy:true,isolation:true,cleanup:true};
  assert(!registration(template,v,owner).guided_replay);
  const c=registration(template,{...v,exclusive:true},owner);
  assert(c.guided_replay);assert.equal(c.production.pair.peer.token_env,'INSIGHT_PEER_TOKEN');
  assert.equal(c.production.pair.peer.target.ip,v.peerIP);
  for(const invalid of [{peerIP:v.src},{peerName:v.activeName},{appVIP:v.ve},{trafficGroup:'/Common/traffic-group-local-only'}])
    assert.throws(()=>registration(template,{...v,...invalid},owner));
});
test('registration starts inactive, preserves explicit approvals and checks topology',()=>{
  const inactive=registration(template,settings,owner);
  assert.equal(inactive.guided_replay,false);assert.deepEqual(inactive.safety.public_routes,[]);
  assert.equal(inactive.production.owner_id,owner);
  const c=registration(template,{...settings,privacy:true,cleanup:true,isolation:true},owner,0);
  assert.equal(c.safety.review_until_epoch,3*86400);
  assert.equal(c.guided_replay,true);assert.equal(c.sandbox.provisioning.enabled,true);
  assert.deepEqual(c.production.capture.allow,['app.example.test|/orders']);
  assert.deepEqual(c.safety.public_routes,c.production.capture.allow);
  for(const change of [{src:settings.vip},{vePin:settings.capturePin},{days:'31'},{paths:'/orders?x'},{rules:'bad'},{worker:'0.0.0.0'}])
    assert.throws(()=>registration(template,{...settings,...change},owner));
});
test('controller bootstrap never overwrites the working baseline or reseeds an interrupted volume',t=>{
  const base=mkdtempSync(tmpdir()+'/seed-'),dir=base+'/data',seed=base+'/seed.json';
  t.after(()=>rmSync(base,{recursive:true,force:true}));
  const c=registration(template,settings,owner);
  writeFileSync(seed,JSON.stringify(c));
  const dest=dir+'/live.config.json';
  mkdirSync(dir);initialize(dir,seed);
  c.ingestion.baseline='kept';writeFileSync(dest,JSON.stringify(c));initialize(dir,seed);
  assert.equal(JSON.parse(readFileSync(dest)).ingestion.baseline,'kept');
  for(const mismatch of [x=>x.production.owner_id='a'.repeat(32),x=>x.sandbox.management.target.ip='192.0.2.22',x=>x.ingestion.sandbox_virtual='/Common/other',x=>x.bind_ip='192.0.2.25']){
    const other=structuredClone(c);mismatch(other);writeFileSync(seed,JSON.stringify(other));
    assert.throws(()=>initialize(dir,seed),/identities differ/);
    assert.equal(JSON.parse(readFileSync(dest)).ingestion.baseline,'kept');
  }
  rmSync(dest);writeFileSync(dir+'/marker','recovery');assert.throws(()=>initialize(dir,seed));
});
const finding={cve:'CVE-2025-12345',component:'orders',version:'1.0',status:'affected'};
const report={application:'portal',deployment:'blue',scannedAt:'2025-01-01T00:00:00Z',scanId:'first',findings:[finding]};
const fixed={...report,scanId:'second',scannedAt:'2025-02-01T00:00:00Z',findings:[{...finding,status:'fixed',version:'1.1'}]};
const sample={version:'2.0',vulnerabilities:[{cve:{id:finding.cve,lastModified:'2025-01-16T18:20:11.000',
  cisaExploitAdd:'2025-01-14',metrics:{cvssMetricV31:[{cvssData:{baseScore:9,version:'3.1'}}]},references:['ignored']}}]};
test('reports require matching, later evidence and never infer a fix from omission or NVD updates',()=>{
  const db={};
  assert.throws(()=>scan(db,fixed));scan(db,report);
  assert.throws(()=>scan(db,{...fixed,deployment:'green'}));
  assert.throws(()=>scan(db,{...fixed,scanId:'first'}));
  scan(db,{...fixed,findings:[{...finding,component:'other'}]});
  feed(db,sample);
  assert.equal(db.findings[0].status,'open');assert(!JSON.stringify(db).includes('ignored'));
  scan(db,fixed);
  const review=dashboard(db,false,Date.parse('2025-02-02T00:00:00Z'));
  assert.equal(review.rows[0].status,'open');
  assert.equal(review.rows[1].status,'fixed');assert.equal(review.rows[1].review,false);
  assert.equal(review.rows[1].nvd.score,9);assert(review.rows[1].nvd.kev);
  assert.throws(()=>scan(db,report));
  scan(db,{...report,scannedAt:'2025-03-01T00:00:00Z',scanId:'third'});
  assert.equal(db.findings[0].status,'reopened');
});
test('NVD lookup permits only a fixed ID request and rejects mismatched or failed responses',async()=>{
  const request=async (url,options)=>{
    assert.equal(url,'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='+finding.cve);
    assert.equal(options.redirect,'error');return Response.json(sample);
  };
  assert.deepEqual(await lookup(finding.cve,request),sample);
  await assert.rejects(lookup('other',request));
  await assert.rejects(lookup('CVE-2020-1234',async()=>Response.json(sample)));
  await assert.rejects(lookup(finding.cve,async()=>new Response(null,{status:429})));
  for(const op of ['setup/status','cve/feed','cve/scan']){
    assert(allowed('admin',op));
    for(const role of ['analyst','operator','auditor'])assert(!allowed(role,op));
  }
});
