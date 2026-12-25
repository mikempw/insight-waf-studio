// Link the command lists, not the missing historical appliance baseline.
// The earlier HTTP counters are descriptive, never a paired traffic receipt.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {dualUndo} from '../test/rc29-network.mjs';
import {fixture,pins} from '../test/rc30-live-ltm.mjs';
import {affinityVectors} from '../public/rc91-affinity-vectors.mjs';
import {checkAffinityReceipt} from '../test/rc91-protocol-trial.mjs';
import {pairedRows} from './rc91-paired-rows.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const transcript=commands=>sha(commands.join('\n'));
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const receiptDigest='6d1900275f3ca2fea19f3c7d30bae515a1566946779741d898a2f919b86a3670';
const historyDigest='05dd79c37b651352ced71a990b5a45c0aa9f651e5d0b35425b63a93eaf857c14';
function pinned(source,digest){
 assert.ok(typeof source==='string'&&source.length<32768);
 const lf=source.replaceAll('\r\n','\n');
 assert.equal(sha(lf),digest);
 return JSON.parse(lf);
}

// A comparison is a separately observed service, never a suggested edit
// to apply automatically. Preserve diagnostics even if both VEs disagree.
function comparisons(rows,vectors){
 const results=new Map(Object.values(rows).map(([id,,bucket])=>[id,bucket]));
 const repairs={};
 function offer(id,alternative,reason){
  if(results.get(id)==='A')return;
  assert.equal(results.get(id),'R',id);
  assert.equal(results.get(alternative),'A',alternative);
  const batch=key=>vectors.find(v=>v.id===key).commands;
  const from=batch(id),to=batch(alternative);
  assert.deepEqual(from.slice(0,7),to.slice(0,7));
  assert.equal(to.length,8);
  assert.notDeepEqual(from,to);
  repairs[id]={alternative,reason};
 }
 for(const mode of ['source','fast']){
  offer(mode+'-combined',mode,'Test setup separately. Creating and deleting an explicitly tagged VLAN in the same transaction was rejected. Keep all eight deletes as a separate inverse. This does not test committed restoration.');
 }
 const source='Use TCP and HTTP for source address persistence. This replaces FastHTTP and changes connection handling.';
 const httpCookie='Use TCP and HTTP with cookie persistence. This changes the listener profiles and requires HTTP traffic.';
 for(const type of ['normal','fast','tcp']){
  const simple=type==='normal'?'source':type==='tcp'?'tcp-source':'fast';
  const note=type==='fast'?' Use FastHTTP without persistence only when affinity is optional.':' Keep source address as the sole primary.';
  offer(type+'-source-no',type==='tcp'?'tcp-source':'source',type==='fast'?source:'Enable the intended primary profile explicitly.');
  offer(type+'-cookie','normal-cookie',httpCookie);
  if(type==='fast')offer('fast-cookie-source','fast-cookie','Keep FastHTTP and the cookie primary, remove the unsupported source address fallback. Clients without a usable cookie lose fallback affinity.');
  else offer(type+'-cookie-source','normal-cookie-source',httpCookie+' Source address remains the fallback.');
  offer(type+'-same',simple,'The same persistence type cannot be primary and fallback here.'+note);
  offer(type+'-fallback',simple,'A fallback requires a primary.'+note);
  offer(type+'-reverse',simple,'A cookie profile cannot serve as fallback here.'+note);
  offer(type+'-absent',simple,'The referenced persistence profile is missing. Check the profile name and its partition.'+note);
  offer(type+'-two',type==='fast'?'fast-cookie':simple,type==='fast'?'Keep only the cookie primary. FastHTTP rejected source address persistence, and the proposal marks two defaults.':'The proposal marks two defaults. Choose a single persistence strategy.'+note);
 }
 offer('fast-source','source',source);
 offer('fast-tcp','fast','Use the standalone FastHTTP profile. Removing TCP changes transport processing.');
 offer('fast-http','fast','FastHTTP handles HTTP processing here. Removing the additional HTTP profile changes the available HTTP features.');
 offer('fast-udp','fast','Use TCP for the FastHTTP service. This changes the transport and is unsuitable for UDP clients.');
 offer('udp-cookie','udp-source','UDP has no HTTP cookie processing here. Using the source address changes the persistence key.');
 offer('udp-fast','fast','Use FastHTTP with TCP alone. This changes the transport and is unsuitable for UDP clients.');
 for(const side of ['client','server','implicit','split']){
  offer('fast-'+side,'fast','Attach FastHTTP once with an explicit all context. This covers both sides of the listener.');
 }
 assert.deepEqual(Object.keys(repairs).sort(),[...results].filter(([,v])=>v==='R').map(([id])=>id).sort());
 return repairs;
}

export function affinityIndex(source,prior=read('test/rc30-ltm-traffic.json')){
 const receipt=checkAffinityReceipt(pinned(source,receiptDigest));
 const {version,build,profiles,started,finished,vectorDigest,evidence,reports}=receipt;
 const vectors=affinityVectors();
 assert.equal(sha(JSON.stringify(vectors)),vectorDigest);
 const rows=pairedRows(vectors,reports);
 const history={},archive=pinned(prior,historyDigest);
 function sample(key){
  const entry=archive[key];
  assert.equal(entry.mode,key==='fast'?'fast':'source');
  assert.equal(entry.proposalVerified,false);
  assert.equal(entry.samples.length,1);
  const [{success,requests,sources,records}]=entry.samples;
  assert.equal(success,true);
  assert.equal(requests,key==='source'?48:24);
  assert.equal(sources.length,requests/12);
  for(const [a,b] of sources)assert.equal(a+b,12);
  if(key==='source')assert.equal(records,sources.length);
  return {requests,sources,...(records===undefined?{}:{records})};
 }
 for(const mode of ['source','fast']){
  const forward=fixture(mode),combined=[...forward,...dualUndo];
  const fixtureSha256=sha(JSON.stringify([forward,dualUndo]));
  assert.equal(fixtureSha256,pins[mode]);
  const forwardSha256=transcript(forward),combinedSha256=transcript(combined);
  assert.equal(rows[forwardSha256]?.[0],mode);
  assert.equal(rows[combinedSha256]?.[0],mode+'-combined');
  history[mode]={fixtureSha256,forwardSha256,combinedSha256,undoSha256:transcript(dualUndo),
   sample:sample(mode),...(mode==='source'?{initial:sample('sourceInitial')}:{})};
 }
 const index={schema:1,purpose:'paired-affinity-reference',version,build,profiles,started,finished,
  recordedAt:new Date(finished).toISOString(),vectorDigest,evidence,receiptDigest,historyDigest,
  validationOnly:true,unchanged:true,status:'HOLD',nativeVerified:false,eligible:false,
  rollbackVerified:false,trafficVerified:false,reentryAuthorized:false,deploymentEnabled:false,
  baselineVerified:false,historicalBuildVerified:false,rows,history,repairs:comparisons(rows,vectors)};
 const encoded=JSON.stringify(index);
 const module='// Generated by scripts/rc91-affinity-index.mjs. Separate archived traffic and current command observations.\n'+
  'export default '+encoded+';\n';
 return {index,binding:sha(encoded),module};
}
if(import.meta.main){
 const [mode]=process.argv.slice(2);
 assert.ok(process.argv.length===3&&['--write','--check'].includes(mode));
 const output=new URL('../public/rc91-affinity-data.mjs',import.meta.url);
 const {module,binding}=affinityIndex(read('test/rc91-ve-affinity.json'));
 if(mode==='--write')writeFileSync(output,module,{flag:'wx'});
 assert.equal(readFileSync(output,'utf8').replaceAll('\r\n','\n'),module);
 console.log(JSON.stringify({binding,status:'HOLD',deploymentEnabled:false}));
}
