import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {stages,undo} from '../test/rc41-sites.mjs';
import {siteHistory} from '../public/rc91-failover-history.mjs';
import {editInspector} from './rc91-edit-replay.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');

// RC.41 retained aggregate answers and monitor states separately from
// its lab commands. It did not retain a hash joining them. Convert the
// eight GTM objects and model the two transports as DNS-profile virtuals.
// The original listener VLAN and its network are outside this comparison.
function topology(){
 assert.equal(sha(JSON.stringify([stages,undo])),'02e5b1d8b4462826db1ce7a57e8b027506bbbd887f4fb3e24c9f701d61b115e0');
 const lines=stages.slice(0,8).map(cmd=>{
  const [,name,settings]=/^create (gtm [a-z ]+ \/Common\/\S+)(?: (.+))?$/.exec(cmd);
  return name+' { '+(settings?settings.replaceAll(' add {',' {')+' ':'')+'}';
 });
 for(const cmd of stages.slice(8)){
  const [,name,ip,protocol]=/^create gtm listener (\S+) address ([0-9.]+) port 53 ip-protocol (udp|tcp) /.exec(cmd);
  lines.push('ltm virtual '+name+' { destination /Common/'+ip+':53 ip-protocol '+protocol+
   ' profiles { /Common/'+protocol+' { } /Common/dns { } } }');
 }
 return lines.join('\n')+'\n';
}
export async function compareSites(native=false){
 const raw=readFileSync('test/rc41-sites.json','utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'980d5731bc725c93feb6a54a45f858f56f35e9c12ee3e60ad2ffe17df69346db');
 const data=JSON.parse(raw);
 assert.equal(data.version,siteHistory.version);
 assert.equal(data.build,siteHistory.build);
 assert.equal(data.proposalVerified,false);
 assert.equal(siteHistory.proposalVerified,false);
 assert.equal(data.samples.length,3);
 assert.equal(data.monitor.length,3);
 const change=topology(),base='sys provision gtm { level nominal }\nsys provision ltm { level nominal }\n';
 const {inspect}=editInspector(native,'merge');
 let replies=0,counterexamples=0;
 for(const [i,sample] of data.samples.entries()){
  const [east,west]=data.monitor[i];
  assert.match(sample,/^[45]{8}$/);
  assert.deepEqual(siteHistory.phases[i],{phase:['before','outage','return'][i],east,west,
   eastReplies:sample.split('4').length-1,westReplies:sample.split('5').length-1});
  const dns_query={name:'qa.example.invalid',health:{
   '/Common/qa_east_host:east_service':east,'/Common/qa_west_host:west_service':west
  }};
  for(const protocol of ['udp','tcp']){
   const flow=JSON.stringify({source:'198.18.77.10',destination:'198.18.77.6',port:53,protocol,dns_query});
   const model=async text=>{
    const tx=await inspect(base,text,undefined,flow);
    assert.ok(tx.flow.review&&!tx.rollback_gate.verified);
    const decision=tx.flow.after.dns_site;
    assert.equal(decision.status,'CANDIDATE',decision.reason);
    assert.equal(decision.port,8443);
    for(const flag of ['native_verified','response_verified','traffic_verified','health_verified'])assert.equal(decision[flag],false);
    return decision.address;
   };
   const observed=await model(change);
   for(const code of sample)assert.equal(observed,'198.18.78.'+code);
   // Test sensitivity to preference order and never reclassify a reversed
   // topology as a source of evidence for the original configuration.
   const reversed=await model(change.replace(/member-order ([01])/g,(_,n)=>'member-order '+(1-Number(n))));
   assert.equal(reversed,'198.18.78.5');
   if(reversed!==observed)counterexamples++;
  }
  // No per-protocol tag survived. Count each reply exactly once.
  replies+=sample.length;
 }
 assert.equal(counterexamples,4);
 return {phases:3,replies,counterexamples,proposalVerified:false,liveTraffic:false};
}
