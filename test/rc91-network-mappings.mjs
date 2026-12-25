// Offline mapping review only. Resolve each narrowly described edit back
// to an existing declaration in the same paired, receipt-pinned sample.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const counts={gatewaycustom:18,vsixcustom:26,dnswafcustom:12,iroutecustom:19,failmore:15,methodmore:12};
const advice={
 gatewaycustom:{
  self:'The gateway is the inside self IP. The example uses 198.18.43.241 as a separate next hop. Verify the router address on the inside VLAN.',
  outside:'The proposed gateway is outside both local subnets. The example uses 198.18.43.241 on the inside VLAN. Check next-hop reachability.',
  recursive:'The gateway lies inside its own destination network. The example uses 198.18.43.241 on the directly connected inside network.',
  'host-bits':'Clear the host bits in the destination. The example routes 198.18.44.0/24. Check whether you meant the whole subnet or one host.',
  'back-missing':'The example adds inside self IP 198.18.43.240/24 with allow-service none on that address. Check address ownership and VLAN connectivity before use.',
  tag:'Both VLANs use tag 3071. The example gives the inside VLAN tag 3072. Check the switch and trunk assignments.',
  source:'The example clears host bits to match the full client network 198.18.42.0/24. Check the intended client scope before accepting a subnet match.',
  snat:'No translation pool is named. The example switches to automap, which changes how the source address is chosen. Verify available self IPs and return routing.',
  pool:'The example selects the declared svc91_origin pool instead of the missing svc91_absent pool. Verify the intended backend members and ports.'
 },
 vsixcustom:{
  'back-host':'The example changes the inside self IP prefix from /128 to /72 so the router is on a connected network. Check your actual link prefix.',
  tie:'The example removes the second route for 2001:db8:e13::/72 and keeps only the next hop ending in c2. Verify whether you need a redundant path.',
  self:'The gateway is the inside self IP. The example uses a separate next hop at 2001:db8:e12::c2. Verify the router address.',
  outside:'The proposed gateway is outside the connected prefixes. The example uses 2001:db8:e12::c2 on the inside VLAN. Verify reachability.',
  recursive:'The gateway is inside its own destination prefix. The example routes through 2001:db8:e12::c2 on the connected inside network.',
  'host-bits':'Clear the destination host bits. The example routes 2001:db8:e13::/72. Verify whether the intent was a subnet or a single host.',
  'direct-route':'The proposed route targets the connected client network. The example changes the destination to the backend prefix 2001:db8:e13::/72. Confirm the intended route.',
  'back-missing':'The example adds the inside self IP 2001:db8:e12::a1/72 with allow-service none on that address. Check address ownership and connectivity.',
  'back-mask':'The example changes both the inside self IP and its prefix to 2001:db8:e12::a1/72 to include the router. Verify the address and link prefix.',
  tag:'Both VLANs use tag 3011. The example moves the inside VLAN to tag 3012. Verify the switch and trunk assignments.',
  source:'The example clears the source host bits to match the full 2001:db8:e11::/72 client network. Check whether this scope is appropriate.',
  snat:'No translation pool is named. The example switches to automap. Check which IPv6 self IPs can provide translation and whether return routing works.',
  pool:'The example selects the declared edge91_origin pool in place of edge91_absent. Check the intended IPv6 backends and ports.'
 },
 dnswafcustom:{
  'missing-dc':'The example restores the zone92_east data center declaration used by the east server. Verify site placement and availability separately.',
  'query-tcp-udp':'Use the TCP transport profile on the TCP port 53 listener. The example leaves the separate UDP listener and DNS profile intact.',
  'no-fallback':'The example adds an unconditional rule that enables shop92_guard for requests outside the first match. Check that the broader WAF coverage is intended.',
  'route-pool':'The example forwards matching requests to the declared shop92_shop pool instead of the missing shop92_shop_absent pool. Verify the destination.'
 },
 iroutecustom:{
  'no-http':'Attach the HTTP profile to parse requests for the HTTP_REQUEST event. The example assumes HTTP traffic on this listener.',
  'missing-pool':'The iRule references an absent pool. The example selects api92_catalog. Check where the matching traffic should go.',
  'missing-rule':'The listener references a missing iRule. The example attaches the declared api92_route rule. Review its pool selection before use.',
  'detached-pool':'The detached iRule still references a missing pool. The example selects api92_catalog and attaches api92_route to the listener, activating its routing logic.',
  member:'Align the pool member address with the declared api92_catalog_node at 192.0.2.182. Confirm the intended server before changing the endpoint.'
 },
 failmore:{
  legacy:'Use member-order 1 for the west pool member. The example leaves east first and keeps the Wide IP pool order unchanged.',
  'empty-prober':'The example gives the BIG-IP prober device the address 198.51.100.120. Verify the intended device and reachable probing address.',
  'unknown-dc':'The example assigns the prober to the declared site91_other_east data center. Confirm the intended probing site.',
  'bad-probe':'The example uses the declared site91_other_tcp monitor for the west service. Verify the health check and port before relying on failover.',
  'missing-profile':'Declare site91_other_query with /Common/dns as its parent. The example retains both listener references. Check the inherited DNS settings.'
 },
 methodmore:{
  wrong:'Remove the unsupported operator from the HEAD condition. The example keeps HEAD as the only method value. Verify the intended match.',
  absent:'The example selects method91_other_shop instead of the missing pool and explicitly matches PUT on the request. Verify the chosen backend.',
  unparsed:'Attach the HTTP profile so the listener can inspect the PATCH request method. Check that the request is available in clear text after any TLS termination.'
 }
};

export async function networkMappings(){
 await prepareFull();
 const result=[],seen=new Set();
 for(const [part,count] of Object.entries(counts)){
  const rows=selectCases('rc88-full-asm-'+part),record=readReceipt(part);
  assert.equal(record.inputs,hash(JSON.stringify(rows.map(row=>hash(row.text)))));
  assert.deepEqual(record.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
  assert.deepEqual(record.reports[0],record.reports[1]);
  assert.ok(record.validationOnly&&record.unchanged&&!record.deploymentEnabled&&!record.rollbackVerified);
  const start=result.length;
  for(const {index,module,text:change} of rows){
   const outcome=record.reports[0][index];
   if(outcome[1]==='ACCEPTED')continue;
   assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED'].includes(outcome[1]),module);
   const matches=Object.keys(advice[part]).filter(k=>module.endsWith('-'+k));
   assert.equal(matches.length,1,module);
   const [key]=matches;
   const target=part==='methodmore'?{wrong:'head',absent:'put',unparsed:'patch'}[key]:
    part==='failmore'&&key==='missing-profile'?'derived':'standard';
   const fixed=rows.filter(r=>r.module===module.slice(0,-key.length)+target);
   assert.equal(fixed.length,1,module);
   const [{text,index:other}]=fixed;
   for(const report of record.reports)assert.deepEqual(report[other],[0,'ACCEPTED'],module);
   // Guard against silently switching listener groups, adding unrelated
   // policy work, or dropping existing resources in the comparison.
   const before=change.trimEnd().split('\n'),after=text.trimEnd().split('\n');
   const removed=before.filter(s=>!after.includes(s)),added=after.filter(s=>!before.includes(s));
   const insertion=['back-missing','missing-dc','missing-profile'].includes(key);
   const expected=insertion?[0,1]:key==='tie'?[1,0]:key==='detached-pool'?[2,2]:[1,1];
   assert.deepEqual([removed.length,added.length],expected,module);
   assert.deepEqual(before.filter(s=>after.includes(s)),after.filter(s=>before.includes(s)),module);
   if(part==='methodmore'){
    const method=s=>s.match(/http-method [^{}]*values \{ (\w+) \}/)?.[1];
    assert.equal(method(change),{wrong:'HEAD',absent:'PUT',unparsed:'PATCH'}[key]);
    assert.equal(method(text),method(change));
   }
   assert.ok(!seen.has(change),module);
   seen.add(change);
   result.push(Object.freeze({part,index,change,text,advice:advice[part][key]}));
  }
  assert.equal(result.length-start,count,part);
 }
 return Object.freeze(result);
}
