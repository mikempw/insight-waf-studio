// The same command arrays were used in the original lab harness. The
// historical traffic file has no build, start-state or proposal binding.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {priority,priority6,identity,identity6} from '../test/rc32-live.mjs';
import {recovered} from '../test/rc32-recovery.mjs';
import {dualUndo} from '../test/rc29-network.mjs';
import {dualVectors} from '../public/rc91-dual-vectors.mjs';
import {checkDualReceipt} from '../test/rc91-protocol-trial.mjs';
import {pairedRows} from './rc91-paired-rows.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const transcript=commands=>sha(commands.join('\n'));
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const receiptDigest='ccae24de23cf1404796a0c0a0e1ae81fbe7514a0684f8fab95ad42418e77aa90';
const historyDigest='b7004c845350e03f5257bd98a930fdde1965161ef076e5751c2789e0fd916589';

function pinned(raw,digest){
 assert.ok(typeof raw==='string'&&raw.length<=32768);
 const source=raw.replaceAll('\r\n','\n');
 assert.equal(sha(source),digest);
 return JSON.parse(source);
}

function comparisons(vectors,rows){
 const verdicts=new Map(Object.values(rows).map(([id,,bucket])=>[id,bucket]));
 const repairs={};
 const steps={
  'combined':['','Keep setup and removal separate. The combined transaction creates and deletes explicitly tagged VLANs. The accepted setup still needs its own verified rollback.'],
  'duplicate-node':['','Give the second node a distinct address. Reusing an address can also defeat the intended separation of backends.'],
  'unknown-monitor':['','Use a monitor present in the target inventory. The example uses the built-in HTTP monitor. Confirm the response it should require.'],
  'source-bits':['-source-host','Use a host prefix to keep this one source address. To allow a subnet instead, supply its aligned network address.'],
  'source-other':['','Match the client source prefix to the listener address family. This example restores the original client subnet.'],
  'host-bare':['-source-host','Use the full host prefix length for a single client.'],
  'network-bare':['','Provide the network prefix length explicitly. The alternative accepts the original lab subnet.'],
  'network-bits':['-host-mask','A network mask requires an aligned destination. Use a full host mask for a single listener address.'],
  'bad-profile':['','Match the TCP and HTTP profiles with the TCP protocol. Changing transport is unsuitable for UDP clients.']
 };
 for(const {id} of vectors){
  const bucket=verdicts.get(id);
  if(bucket==='A')continue;
  assert.equal(bucket,'R',id);
  const [family,...kind]=id.split('-');
  const [suffix,reason]=steps[kind.join('-')]??[];
  assert.ok(reason,id);
  const alternative=family+suffix;
  assert.equal(verdicts.get(alternative),'A',alternative);
  repairs[id]={alternative,reason};
 }
 return repairs;
}

export function dualIndex(source,prior=read('test/rc32-traffic.json')){
 const receipt=checkDualReceipt(pinned(source,receiptDigest));
 const {version,build,profiles,started,finished,vectorDigest,evidence,reports}=receipt;
 const vectors=dualVectors();
 assert.equal(sha(JSON.stringify(vectors)),vectorDigest);
 const rows=pairedRows(vectors,reports);
 const history={},archive=pinned(prior,historyDigest);
 for(const sample of Object.values(archive)){
  assert.ok(sample.restored);
  assert.deepEqual(sample.samples.slice(0,2),['AAAAAAAA','BBBBBBBB']);
  assert.ok(sample.samples.every(round=>/^[AB]{8}$/.test(round)));
 }
 const probes=archive.ipv6.probes;
 assert.deepEqual(probes.map(p=>p.traffic),archive.ipv6.samples.slice(2));
 assert.ok(!recovered(probes.slice(0,-1))&&recovered(probes));
 assert.equal(archive.ipv6Initial.failedAtSeconds,18);
 assert.equal(archive.ipv6Initial.samples.at(-1),'AABAAAAB');
 for(const [name,forward,fixtureSha256] of [['four',priority,identity],['six',priority6,identity6]]){
  const combined=[...forward,...dualUndo];
  assert.equal(sha(JSON.stringify([forward,dualUndo])),fixtureSha256);
  const forwardSha256=transcript(forward),combinedSha256=transcript(combined);
  assert.equal(rows[forwardSha256]?.[0],name);
  assert.equal(rows[combinedSha256]?.[0],name+'-combined');
  history[name]={fixtureSha256,forwardSha256,combinedSha256,undoSha256:transcript(dualUndo),
   ...(name==='four'?{sample:archive.ipv4}:{sample:archive.ipv6,initial:archive.ipv6Initial,timing:archive.ipv6Timing})};
 }
 const index={schema:1,purpose:'paired-dual-reference',version,build,profiles,started,finished,
  recordedAt:new Date(finished).toISOString(),vectorDigest,evidence,receiptDigest,historyDigest,
  validationOnly:true,unchanged:true,status:'HOLD',nativeVerified:false,eligible:false,
  rollbackVerified:false,trafficVerified:false,reentryAuthorized:false,deploymentEnabled:false,
  baselineVerified:false,historicalBuildVerified:false,rows,history,repairs:comparisons(vectors,rows)};
 const encoded=JSON.stringify(index);
 const module='// Generated by scripts/rc91-dual-index.mjs. Historical traffic and separate validations.\n'+
  'export default '+encoded+';\n';
 return {index,binding:sha(encoded),module};
}
if(import.meta.main){
 const [mode]=process.argv.slice(2);
 assert.ok(process.argv.length===3&&['--write','--check'].includes(mode));
 const output=new URL('../public/rc91-dual-data.mjs',import.meta.url);
 const {module,binding}=dualIndex(read('test/rc91-ve-dual.json'));
 if(mode==='--write')writeFileSync(output,module,{flag:'wx'});
 assert.equal(readFileSync(output,'utf8').replaceAll('\r\n','\n'),module);
 console.log(JSON.stringify({binding,status:'HOLD',deploymentEnabled:false}));
}
