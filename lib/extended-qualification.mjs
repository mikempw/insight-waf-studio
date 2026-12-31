// Only a release-pinned record of committed changes can open this gate.
// Discovery, merge verification and discarded TMSH surveys are ineligible.
import {requirePaired107} from './paired107.mjs';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {extendedRow as scopedRow} from './scoped-model106.mjs';
import {requireModuleQualification} from './module-qualification106.mjs';
import {requireAdditionalQualification} from './additional-qualification106.mjs';
import {extendedSamples} from '../public/extended-operations.mjs';
import {extendedRow} from './extended-model.mjs';

const file=new URL('../evidence/extended-106-live.json',import.meta.url);
// Normalized transcript of two isolated runs per controller and VE.
const livePin='fcb9441d6d4ae579b2dc1baf35a6a41d558f0c049d7988f66128171340c8265a';
const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const profiles=['asm,ltm','apm,ltm'];
const pairs=['win32','linux','docker'].flatMap(os=>profiles.flatMap(profile=>
 ['extended','settings'].map(wave=>os+'/'+profile+'/'+wave)));
const history=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];
const samples=Array(4).fill('A'.repeat(16));
const fields=(object,keys)=>same(Object.keys(object).sort(),keys.split(' ').sort());

function shape(command){
 if(typeof command!=='string'||!command.length||command.length>1024||/[\r\n\0]/.test(command))return null;
 const parsed=extendedRow(command);
 if(!parsed||parsed.command!==command||typeof parsed.module!=='string'||typeof parsed.task!=='string')return null;
 return parsed;
}
const identity=row=>JSON.stringify([row.module,row.task]);

// Structural checks are also used with synthetic negative controls. This
// helper alone cannot authenticate a record or authorize any device action.
export function matchesExtendedTranscript(record,rows){
 try{
  if(!Array.isArray(rows)||rows.length!==1||
     !fields(record,'version source stage trials')||record.version!=='1.06'||record.stage!==6||
     typeof record.source!=='string'||!/^[a-f0-9]{40}$/.test(record.source)||
     !Array.isArray(record.trials)||record.trials.length!==pairs.length||!extendedSamples.length)return false;
  const shapes=new Set(),expected={extended:[],settings:[]};
  for(const [index,command] of extendedSamples.entries()){
   const row=shape(command);
   if(!row||shapes.has(identity(row)))return false;
   shapes.add(identity(row));
   const group=index<2?'extended':'settings';
   expected[group].push({group,index:expected[group].length,digest:hash(command),samples,history,replayRejected:true});
  }
  const grants=new Set(),remaining=new Set(pairs);
  const build=record.trials[0].trial;
  if(!digest(build))return false;
  let previous=0;
  for(const run of record.trials){
   const {grant,trial,started,finished,managementRestored,baselineMatched,result}=run;
   if(!fields(run,'grant trial started finished managementRestored baselineMatched result')||
      !digest(grant)||grants.has(grant)||trial!==build||
      !Number.isSafeInteger(started)||!Number.isSafeInteger(finished)||started<=previous||finished<=started||
      managementRestored!==true||baselineMatched!==true)return false;
   grants.add(grant);
   previous=finished;
   const {platform,modules,wave}=result;
   if(typeof platform!=='string'||typeof modules!=='string'||typeof wave!=='string'||!remaining.delete(platform+'/'+modules+'/'+wave)||
      !same(result,{result:'OBSERVED',status:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules,
       platform,wave,batches:expected[wave],cleanup:true,productionApproved:false}))return false;
  }
  // The cohort covers individual operations, never their composition.
  // Fresh parameters require exact agreement with the entire parsed row,
  // including the object key, command, module, task and creation flag.
  const [requested]=rows,parsed=shape(requested.command);
  return remaining.size===0&&!!parsed&&shapes.has(identity(parsed))&&same(parsed,requested);
 }catch{return false}
}

export function requireExtendedQualification(rows){
 if(['protection','paired107'].includes(rows?.[0]?.family)){
  try{return requirePaired107(rows)}catch{throw Error('EXTENDED_UNQUALIFIED')}
 }
 // Separate proofs. A malformed or missing earlier record must never
 // authorize a different operation through an identity-only fallback.
 if(Array.isArray(rows)&&rows.length===1&&!shape(rows[0]?.command)){
  try{
   const candidate=scopedRow(rows[0]?.command);
   if(['carrier','protection'].includes(candidate?.family))throw Error('EXTENDED_UNQUALIFIED');
   if(['gtm','afm','profiles'].includes(candidate?.family))return requireModuleQualification(rows);
   return requireAdditionalQualification(rows);
  }catch{throw Error('EXTENDED_UNQUALIFIED')}
 }
 try{
  if(digest(livePin)){
   const raw=readFileSync(file,'utf8').replaceAll('\r\n','\n');
   if(hash(raw)===livePin&&matchesExtendedTranscript(JSON.parse(raw),rows))return true;
  }
 }catch{/* Missing or unreadable evidence must leave deployment disabled. */}
 throw Error('EXTENDED_UNQUALIFIED');
}
