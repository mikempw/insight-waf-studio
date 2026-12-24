// Paired validation and discard only. All command vectors are compiled from
// reviewed suites. No address, credential or command can enter an MCP argument.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {pairObserver} from './rc88-trial.mjs';
import {batches,prefixes,prefixScript} from './rc60-prefix.mjs';
import {resumeCases,checkpointCases} from './rc72-resume.mjs';
import {checkedEditorCases} from './rc80-editor.mjs';
import {profileCases} from './rc81-profiles.mjs';
import {networkCases82} from './rc82-network.mjs';
import {additionCases82} from './rc82-additions.mjs';
import rc60 from './rc60-live.json' with {type:'json'};
import resume from './rc72-live.json' with {type:'json'};
import checkpoint from './rc72-controller.json' with {type:'json'};
import editor from './rc80-live.json' with {type:'json'};
import profiles from './rc81-live.json' with {type:'json'};
import network from './rc82-live.json' with {type:'json'};

const hash=x=>createHash('sha256').update(x).digest('hex');
const digest=value=>hash(JSON.stringify(value));
const isHash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const engine='873d0801429a2b4c67d701a2c04ffe11d37905d93b11af099f69d6b9842cf4d7';
const probe='8d97f2a49e12f928eaae5c5379817d9db7cbc958bd9ea8688e8de19dce3e63cc';
const checkEngine=()=>assert.equal(hash(readFileSync('offline/bin/linux-x86_64/bigip-offline')),engine);
const modules=['asm,ltm','apm,ltm'];
const held={result:'OBSERVED',status:'HOLD',purpose:'ve-tmsh',version:'17.5.1.6',build:'0.0.25',engine,
 validationOnly:true,unchanged:true,quarantines:2,exclusiveWriterProven:false,serviceRecoveryVerified:false,
 rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
const partitions=[
 [[false,batches,rc60[0].suite,'f038be5618961cb4a5c1a6225a79826349dae720adbd6972975d93451345d708'],
  ['editor80',checkedEditorCases,editor.editor.suite,'4f5a9a874d2668178a6f0f810e6b5093145616b1ac2128f493e0d31e90fba9ce']],
 [['resume72',resumeCases,resume[0].suite,'cb3a6c842bebf7718f6baefe33b1f0c13355f92697d2a0fcd475507cf2940b3e'],
  ['profiles81',profileCases,profiles.suite,'a75c56c23b99954c81604e3af38872f8e54fe1f49a5a3a732f753bee71de4abc']],
 [['checkpoint72',checkpointCases,checkpoint[0].suite,'ce1e5da118c4bee4eed26bd48920ff4d3231ca87a6f8cbcf151128c2d6ee1f8f'],
  ['network82',networkCases82,network.suites[0],'df370ef0a9a9593312362c77bf196c9beb2a265f626efc77c0a507e25f923355'],
  ['additions82',additionCases82,network.suites[1],'950a7a2bc8fefc1a9ed5c5c4cd0fe00b30c6c84b2232719981d04b8b3ede3b48']]
];
const checksums=['ef5b02ca5b94cae9bba4f7ca84c65ba56fb6cbdc3ed64e13ddc26479b03c9884',
 '92ff4c33d143ab3bebb5521e2b0cd43d1d30a9cec376727234bd0dccd0d8c785',
 'e22389c6023dc7edc82eb00779155c0134f5fa2a8ec89ebfe9f6fd23cf20a521'];
function plan(partition){
 assert.ok(Number.isInteger(partition)&&partition>=0&&partition<partitions.length);
 const selectors=[],commands=[],reports=[];
 for(const [selector,generate,suite,pin] of partitions[partition]){
  const rows=generate(),lists=selector?rows.map(r=>r.commands):rows;
  assert.equal(digest(lists),suite);
  commands.push(...lists);
  selectors.push({selector,pin});
  const results=modules.map((name,i)=>{
   const result={result:'OBSERVED',version:held.version,build:held.build,modules:name,
    risk:selector?'REVIEW':['REVIEW','REVIEW'],explicitTag:'TAG_01070061',suite,
    unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false};
   if(selector)result.accepted=rows.map(({id,stage})=>id+'/'+stage);
   else Object.assign(result,{forward:9,combined:9});
   if(!selector)assert.deepEqual(result,rc60[i]);
   if(selector==='resume72')assert.deepEqual(result,resume[i]);
   if(selector==='checkpoint72')assert.deepEqual(result,checkpoint[i]);
   if(selector==='editor80')assert.deepEqual(result.accepted,editor.editor.acceptedPerProfile);
   if(selector==='profiles81')assert.deepEqual(result.accepted,profiles.acceptedPerProfile);
   return result;
  });
  reports.push(results);
 }
 const inputs=digest(commands);
 assert.equal(inputs,checksums[partition]);
 assert.equal(commands.length,[37,34,34][partition]);
 return {selectors,commands,expected:{partition,inputs,reports,batches:commands.length*2,negativeControls:reports.length*2}};
}

// Public observations attest only to the pinned lab sample. Digest comparison
// cannot establish independent authority or prove service continuity.
export function projectTmsh(record,now=Date.now()){
 const {partition,started,finished,evidence,pairDigest}=record;
 const {expected}=plan(partition);
 assert.ok([started,finished,now].every(Number.isSafeInteger)&&started>0&&started<finished&&finished<=now&&
  now-finished<=3600000&&finished-started<=900000);
 assert.ok(isHash(evidence)&&isHash(pairDigest)&&new Set([evidence,pairDigest,expected.inputs,engine]).size===4);
 const approved=modules.map((name,i)=>{
  const reason=record.profiles[i].reason;
  assert.ok(['RAW_MATCH','SOFTWARE_UPDATE_STATUS_ONLY'].includes(reason));
  return {modules:name,reason};
 });
 const projected={...held,...expected,started,finished,recordedAt:new Date(finished).toISOString(),
  profiles:approved,pairDigest,evidence};
 assert.deepEqual(record,projected);
 assert.ok(Buffer.byteLength(JSON.stringify(projected))<8192);
 return projected;
}

export function compareTmsh(records){
 assert.ok(Array.isArray(records)&&records.length===partitions.length);
 const distinct=new Set(),seen=new Set();
 let total=0,controls=0,previous=0;
 for(const [i,record] of records.entries()){
  const verified=projectTmsh(record,record.finished);
  assert.equal(verified.partition,i);
  assert.ok(verified.started>previous&&!seen.has(verified.evidence));
  assert.deepEqual(verified.profiles,records[0].profiles);
  assert.equal(verified.pairDigest,records[0].pairDigest);
  seen.add(verified.evidence);
  previous=verified.finished;
  total+=verified.batches;
  controls+=verified.negativeControls;
  for(const commands of plan(i).commands)distinct.add(digest(commands));
 }
 assert.deepEqual([total,controls,distinct.size],[210,14,87]);
 return {...held,started:records[0].started,finished:previous,recordedAt:new Date(previous).toISOString(),
  profiles:records[0].profiles.map(({modules,reason})=>({modules,reason})),batches:total,negativeControls:controls,
  distinctPerProfile:distinct.size,distinctNegativeControlsPerProfile:1,
  evidence:digest(['rc88/paired-tmsh',records.map(r=>r.evidence)])};
}

export async function allTmshTrial(host,pins,sockets,anchor,args,script,partition){
 const {selectors,expected}=plan(partition);
 checkEngine();
 assert.equal(hash(script),probe);
 for(const {selector,pin} of selectors)assert.equal(hash(prefixScript(script,selector)),pin);
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args,true);
 const reports=[];
 observe();
 for(const [i,{selector,pin}] of selectors.entries()){
  checkEngine();
  assert.equal(hash(prefixScript(script,selector)),pin);
  // Wait for both streams to finish, including on any negative result.
  // A failed pair must never advance to another selector.
  const settled=await Promise.allSettled([0,1].map(async device=>{
   const [transport,binding]=bind(device);
   return prefixes(transport,script,selector,binding);
  }));
  observe();
  checkEngine();
  if(!settled.every(r=>r.status==='fulfilled'))throw Error('Paired TMSH validation incomplete');
  const results=settled.map(r=>r.value);
  assert.deepEqual(results,expected.reports[i]);
  reports.push(results);
 }
 const first=samples[0],last=samples.at(-1);
 const record={...held,...expected,reports,started:first.started,finished:last.finished,
  recordedAt:new Date(last.finished).toISOString(),profiles:first.profiles.map(({modules,reason})=>({modules,reason})),
  pairDigest:digest(['rc88/paired-tmsh/state',first.stateDigest]),
  evidence:digest(['rc88/paired-tmsh/trial',partition,engine,samples,reports])};
 return projectTmsh(record);
}
