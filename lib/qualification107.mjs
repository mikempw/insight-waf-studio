// Historical controller evidence only. This gate cannot authorize a
// deployment, verify the current target or attest functional traffic.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same,types} from 'node:util';
import {protectionRow,protectionUndo} from './protection107.mjs';
import {requireProtectionQualification} from './protection-qualification107.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const missing='REJECTED 01020036:3',ordered='REJECTED 01070295:3';
const dns={
 file:new URL('../evidence/cache-107-live.json',import.meta.url),
 pin:'405613b05264d5da2208f80a1c3a496d6f7c1b7b0bc1ffa23c779544c7bd2674',
 source:'9822dc0f28212228a311a49ba09a3f90fd2a4e5c',
 trial:'35a02002d47b43a1a4eb764a7c2111a84bfeb2598704eb56c63d909c6a46afbe'
};
const detached={
 file:new URL('../evidence/detached-107-live.json',import.meta.url),
 pin:'f1e9433510ede6684bfffe01c4c66bd3b09df56676c5d1ced345d7128d4715a2'
};
const dosA={source:'1b044d71fb43a4d38971d3aef7b7aa7f894598ea',trial:'430fc64303bcc5fe83446f4c94342d27a0a4b1f65dc0c1d86693b7b6da7e4381'};
const dosB={source:'756c4aa73fa4dd4a2468d4553326a9c9d576a3c0',trial:'821f7474e972d828e1c84f2485168aa4cc88b5f48a43c5ef5bd3f10dd01443a3'};
const appA={source:'8bcedb50483fd45a265090ded99fbdee508437aa',trial:'05ffa70650424ba9d07de2bf146a6acd619890f5d4622193dfdd6fd6f1a004ae'};
const later={source:'f8820408d2c85c384e33a6a9305c463cec639551',trial:'16ef9fe1390bc99fa70ac0347276303720d216c8fe634398b5a20fa6fb3d752b'};

// Keep both sides independent of the wizard registry. In particular the
// application service is removed from the generated application folder.
const examples=[
 {family:'cache',scope:'9ac1b80ca02527d906d19c3de66a83214b9c7ee08481f6090002739c735acb4c',
  evidence:dns,origins:[dns,dns],combined:missing,
  forward:['create ltm dns cache transparent /Common/studio_cache description Regional'],
  undo:['delete ltm dns cache transparent /Common/studio_cache']},
 {family:'resolver',scope:'ec502c7e5814b79eebce0975a90f3e1c8063843f754a6403dd281d9056446b8c',
  evidence:dns,origins:[dns,dns],combined:missing,
  forward:['create ltm dns cache resolver /Common/studio_resolver description Regional'],
  undo:['delete ltm dns cache resolver /Common/studio_resolver']},
 {family:'dos',scope:'6f2389607f038a0b4dfd19e9decd77a1bbd1b498fa119e12d9d48f67770b66aa',
  evidence:detached,origins:[dosA,dosB],combined:ordered,
  forward:['create security dos profile /Common/qa_dos description qa'],
  undo:['delete security dos profile /Common/qa_dos']},
 {family:'app',scope:'378c907aa94f4cd7cd132a5f712870182e5c2e4febe0cfb6ef107ee2f8ebf26a',
  evidence:detached,origins:[appA,later],combined:missing,
  forward:['create sys application service /Common/qa_app template none'],
  undo:['delete sys application service /Common/qa_app.app/qa_app']},
 {family:'linked',scope:'05a98cabd0b7a2e40370160344bb12b2868df962ea8584ce6f4b7b5936813c75',
  evidence:detached,origins:[later,later],combined:ordered,
  forward:['create apm policy access-policy /Common/qa_access type access-policy',
   'create apm profile access /Common/qa_ap access-policy /Common/qa_access log-settings add { /Common/default-log-setting }'],
  undo:['delete apm profile access /Common/qa_ap','delete apm policy access-policy /Common/qa_access']}
];

function paired(evidence){
 const raw=readFileSync(evidence.file,'utf8').replaceAll('\r\n','\n');
 if(hash(raw)!==evidence.pin)return false;
 const record=JSON.parse(raw),{trials}=record;
 const header=evidence===dns?{source:dns.source,trial:dns.trial}:{};
 const remaining=new Map();
 for(const row of examples)if(row.evidence===evidence){
  for(const slot of [1,2])remaining.set(row.family+'/'+slot,row);
 }
 if(!Array.isArray(trials)||trials.length!==remaining.size||!same(record,{version:'1.07',...header,trials}))return false;
 let previous=0;
 const grants=new Set();
 for(const run of trials){
  const {slot,grant,started,finished,result}=run;
  const key=result.family+'/'+slot;
  const row=remaining.get(key);
  if(!row||![1,2].includes(slot)||typeof grant!=='string'||!/^[0-9a-f]{64}$/.test(grant)||grants.has(grant)||
   !Number.isSafeInteger(started)||!Number.isSafeInteger(finished)||started<=previous||finished<=started||
   finished-started>=2700000)return false;
  const {source,trial}=row.origins[slot-1];
  const outcome={result:'OBSERVED',status:'RESTORED',family:row.family,scope:row.scope,
   version:'17.5.1.6',build:'0.0.25',modules:'apm,asm,ltm',disposableCopy:true,
   proposal:hash(row.forward.join('\n')),inverse:hash(row.undo.join('\n')),
   events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
   ...(evidence===detached?{missingDelete:missing}:{}),combined:row.combined,postStateInverse:'CLEAN',
   cleanup:true,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
  if(grant===trial||!same(run,{slot,disposableCopy:true,grant,trial,started,finished,managementRestored:true,
   baselineMatched:true,result:outcome,...(evidence===detached?{source}:{})}))return false;
  previous=finished;
  grants.add(grant);
  remaining.delete(key);
 }
 return remaining.size===0;
}

// Check command boundaries before matching a digest. A single string
// containing a newline cannot stand in for a two-command transaction.
function commands(value){
 if(types.isProxy(value)||!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype||
  ![1,2].includes(value.length)||Reflect.ownKeys(value).length!==value.length+1)return false;
 for(let i=0;i<value.length;i++){
  const entry=Object.getOwnPropertyDescriptor(value,i);
  if(!entry?.enumerable||typeof entry.value!=='string'||/[\r\n\0]/.test(entry.value))return false;
 }
 return true;
}

export function requireBatch107(forward,undo){
 try{
  if(arguments.length===2&&commands(forward)&&commands(undo)&&forward.length===undo.length){
   const match=examples.find(row=>same(row.forward,forward)&&same(row.undo,undo));
   if(match&&paired(match.evidence))return true;
   if(!match&&forward.length===1){
    const row=protectionRow(forward[0]);
    if(row&&protectionUndo(row,undo[0])&&requireProtectionQualification([row])===true)return true;
   }
  }
 }catch{/* A malformed, missing or unreadable observation cannot qualify any command. */}
 throw Error('UNQUALIFIED_107');
}
