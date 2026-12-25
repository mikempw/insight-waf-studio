// Offline audit of the historical TMM traffic observations retained through
// RC.91. These are reviewed receipts, not a harness for running new probes.
// A new or changed receipt needs a separate review of its measurement semantics.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {dual,dualUndo} from '../test/rc29-network.mjs';
import {httpIndex} from './rc91-http-index.mjs';

const pinned={
 'rc29-traffic':'1bef37041e935a4af16715be939890114cdc9fa65098b7325fd57a4561aa9c75',
 'rc30-asm-traffic':'1282853a93140eff0b14912dc7c3cf32f02770b038200fe583f21d5525914536',
 'rc30-combined-traffic':'64ce196d987a0e8593227c38f0f2fa2c2be6e8180441aa11acc616c9df8d3e27',
 'rc30-firewall-traffic':'92781eca75524fa9b05d244ab2ef84b92d4f09721e2a67ea24ccf397e5746c00',
 'rc30-ltm-traffic':'05dd79c37b651352ced71a990b5a45c0aa9f651e5d0b35425b63a93eaf857c14',
 'rc32-traffic':'b7004c845350e03f5257bd98a930fdde1965161ef076e5751c2789e0fd916589',
 'rc41-sites':'980d5731bc725c93feb6a54a45f858f56f35e9c12ee3e60ad2ffe17df69346db',
 'rc42-enforcement':'2e4413c2726f977e42b882011a34795fa88eaa140fdd249e154c0e027e513cae',
 'rc49-traffic':'5f02227d144478dd31a109ac45f8108230bcf00260820179cdd36fe9643997e6',
 'rc50-live':'4decc0a5568a43953a13781463646dc45659ed0e449f8fa2412b9c1ac4c39e43',
 'rc51-live':'8dda461f4365ef795324c65b379b560d58d6ac76c63bce20717c1799a2d0aadf',
 'rc52-live':'935bd2ba44a5d4d710a421c58e3d8f2592317b8364b26e8d649f06debf20a5c5',
};
const sha=text=>createHash('sha256').update(text).digest('hex');
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const counts=text=>Object.fromEntries([...new Set(text)].map(c=>[c,text.split(c).length-1]));
const phases=samples=>Object.fromEntries(Object.entries(samples).map(([name,text])=>[name,counts(text)]));

export function trafficCoverage(load=read){
 const sources=[],records=[];
 const receipts={};
 for(const [name,expected] of Object.entries(pinned)){
  const file='test/'+name+'.json';
  const text=load(file).replaceAll('\r\n','\n');
  if(sha(text)!==expected)throw Error('Unreviewed traffic receipt '+file);
  const capture=JSON.parse(text);
  receipts[name]=capture;
  const first=capture.single?.[0]??capture.sessions?.[0]??capture[0]??capture;
  const build=first.version?first.version+'/'+first.build:first.build??null;
  sources.push({file,lfSha256:expected,build});
 }
 const add=(receipt,path,scope,outcome,measurements)=>{
  records.push({source:'test/'+receipt+'.json',path,scope,outcome,measurements});
 };

 const network=receipts['rc29-traffic'];
 if(network.fixtureSHA256!==sha(JSON.stringify([dual,dualUndo])))throw Error('RC.29 command arrays changed');
 const fixtureFile='test/rc29-traffic.json',receiptFile='test/rc91-ve-http.json';
 const {index,binding}=httpIndex(load(receiptFile),load(fixtureFile));
 const {history}=index;
 // One fixture, two historic runs and two different validation transcripts.
 // Neither abbreviations, subsets nor changed controls inherit these counters.
 const transcripts=[history.forwardSha256,history.combinedSha256].map(sha256=>{
  const [id,count,bucket,code,pair]=index.rows[sha256];
  return {id,count,sha256,bucket,code,observations:pair.map(([result,diagnostic,detail],i)=>
   ({profile:index.profiles[i],bucket:result,code:diagnostic,detail}))};
 });
 const links=[{fixtureFile,fixtureSha256:history.fixtureSha256,receiptFile,
  receiptSha256:index.receiptDigest,indexSha256:binding,recordedAt:index.recordedAt,
  profiles:history.runs.map(({profile},i)=>({profile,path:'runs.'+i})),transcripts,
  validationOnly:true,unchanged:true,trafficVerified:false,rollbackVerified:false,baselineVerified:false}];
 network.runs.forEach((r,i)=>add('rc29-traffic','runs.'+i,'LTM standalone HTTP monitor outage','observed',{
  provisioned:r.provisioned,baseline:r.baseline,outage:r.outage,recovered:r.recovered,
  columns:['originA','originB','missed']
 }));

 // The RC.30 summary strings retain only aggregate counts. RC30.md describes
 // DNS transports, cookie replays and the WAF support ID check.
 add('rc30-asm-traffic','$','ASM on LTM','observed',{
  forwardedGet:receipts['rc30-asm-traffic'].originMethods.length,blockedQaTestWithHttp200:1
 });
 for(const [key,row] of Object.entries(receipts['rc30-combined-traffic'])){
  const [dns,affinity]=row.samples[0].split('\n');
  add('rc30-combined-traffic',key,affinity?'DNS + LTM cookie affinity':'DNS','observed',{
   dnsAnswers:Number(dns.split(' ')[1]),...(affinity?{httpsRequests:Number(affinity.split(' ')[2]),certificateTrustChecked:false}:{})
  });
 }
 for(const [key,row] of Object.entries(receipts['rc30-firewall-traffic'])){
  const [before,enforced,after]=row.samples;
  add('rc30-firewall-traffic',key,key==='afm'?'AFM':'AFM + LTM','observed',{
   columns:['allowedSourceReplies','restrictedSourceReplies'],before,enforced,after
  });
 }
 for(const [key,row] of Object.entries(receipts['rc30-ltm-traffic'])){
  const [{requests,sources:distribution}]=row.samples;
  add('rc30-ltm-traffic',key,key==='fast'?'LTM FastHTTP':'LTM source persistence','observed',{
   requests,originCountsBySource:distribution
  });
 }

 const priority=receipts['rc32-traffic'];
 for(const [key,outcome] of Object.entries({ipv4:'observed',ipv6Initial:'failed',ipv6Timing:'diagnostic',ipv6:'observed'})){
  const {samples,failedAtSeconds,probes}=priority[key];
  add('rc32-traffic',key,'LTM priority '+(key==='ipv4'?'IPv4':'IPv6'),outcome,{
   rounds:samples.map(counts),...(failedAtSeconds?{failedAtSeconds}:{}),
   ...(probes?{recoverySeconds:probes.map(p=>p.seconds),currentPriority:probes.map(p=>p.current)}:{})
  });
 }
 const sites=receipts['rc41-sites'];
 add('rc41-sites','$','DNS monitored site failover and return','observed',{
  answersBySite:sites.samples.map(counts),monitor:sites.monitor,priorIssues:sites.beforeCorrection.length
 });
 add('rc42-enforcement','$','AFM + ASM + DNS + LTM staged and enforced policy','observed',{
  phases:receipts['rc42-enforcement'].samples
 });

 // Preserve polling rounds separately. RC.49 required the last two rounds
 // per phase to match. Earlier rounds include transitions and HTTP 503s.
 receipts['rc49-traffic'].forEach((row,i)=>add('rc49-traffic',String(i),'LTM HTTP priority',
  row.outcome==='REHEARSED'?'observed':'recoveredFailure',{
   result:row.outcome,rounds:Object.fromEntries(Object.entries(row.samples).map(([p,rounds])=>[p,rounds.map(counts)]))
  }));
 function session(receipt,path,row,scope){
  // A healthy canary in the follower fault run was itself marked recovered.
  const result=row.result;
  const outcome=result==='REHEARSED'?'observed':result==='QUARANTINED'?'held':'recoveredFailure';
  add(receipt,path,scope,outcome,{
   scenario:row.scenario,provisioned:row.modules.split(','),result,probes:phases(row.samples)
  });
 }
 const journal=receipts['rc50-live'];
 journal.single.forEach((r,i)=>session('rc50-live','single.'+i,r,'LTM HTTP standalone'));
 journal.pair.forEach((pair,i)=>pair.devices.forEach((r,j)=>
  session('rc50-live','pair.'+i+'.devices.'+j,r,'LTM HTTP '+(j?'follower':'canary')+(pair.fault?' in follower fault trial':''))));
 const planned=receipts['rc51-live'].steps;
 const later=receipts['rc52-live'];
 const probes=steps=>Object.fromEntries(steps.filter(p=>p.samples).map(p=>[p.phase,counts(p.samples)]));
 add('rc51-live','steps','LTM HA planned handoff','observed',{probes:probes(planned)});
 later.sessions.forEach((r,i)=>session('rc52-live','sessions.'+i,r,'LTM HTTP journal session'));
 add('rc52-live','ha','LTM HA active guest pause','interrupted',{
  probes:probes(later.ha.phases),duringPause:counts(later.ha.duringPause),resumeRoles:later.ha.resumeRoles
 });
 session('rc52-live','crash.rows.0',later.crash.rows[0],'LTM HTTP controller crash');

 const outcomes={};
 for(const {outcome} of records)outcomes[outcome]=(outcomes[outcome]??0)+1;
 return {
  scope:'Historical traffic observations through RC.91. No new probes or appliance access.',
  totals:{receipts:sources.length,records:records.length,outcomes},
  binding:{
   rc29FixtureSha256:network.fixtureSHA256,
   rc29Scope:'Digest of JSON forward and inverse command arrays only. No complete running baseline.',
   haScope:'RC.51 and RC.52 hash selected LTM service objects. Peer comparison omits vs-index.',
   completeBaselineAndChangeBindings:0,pairedRc91ValidationLinks:links.length,
   pairedCommandTranscripts:transcripts.length,matchedHistoricalRecords:history.runs.length,links,
   proposalVerified:false,rollbackVerifiedForCustomer:false,deploymentEnabled:false
  },
  limits:[
   'Counts are receipt entries. Repeated fixtures and individual fleet members are separate records, with no claim of unique configurations.',
   'Observed means the specified traffic behavior occurred, including expected blocks. Provisioning alone gives no module traffic coverage.',
   'Receipt hashes cover LF-normalized UTF-8 files. They do not authenticate a device or identify its configuration. Missing build metadata stays null.',
   'A and B count backend replies. X means HTTP 503 in RC.49 and RC.50, and a failed attempt during the RC.52 pause. Missing phases had no retained probes.',
   'The IPv6 diagnostic and final trial do not erase the earlier failure. HA recovery included lost requests and dual-active reports. Established sessions remain unqualified.',
   'RC.91 links the RC.29 HTTP creation batch and the combined creation and cleanup batch by exact command content. The cleanup was never tested alone on a committed service in this validation trial.',
   'Verify-merge, validation-only transactions and synthetic runs cannot establish traffic behavior. No historical traffic result transfers to RC.91 or to a customer plan.'
  ],
  sources,records
 };
}
if(import.meta.main)console.log(JSON.stringify(trafficCoverage(),null,2));
