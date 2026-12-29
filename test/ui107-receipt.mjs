// Offline export from one attended Linux browser trial on a disposable copy.
// The caller must supply the files for the exact grant digest and independently
// pin the package source, supervisor and trial code. Journal bytes alone do
// not authenticate their origin or authorize any operation.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {compileProposal,inverseLines} from '../lib/verified-plan.mjs';
import {pairedUndo} from '../lib/paired107.mjs';
import {combinedGroups,combinedBatches,combinedWorkerTarget,requireBrowserBatch} from './combined107-exercise.mjs';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const commit=value=>typeof value==='string'&&/^[a-f0-9]{40}$/.test(value);
const time=value=>Number.isSafeInteger(value)&&value>0;
const fail=()=>{throw Error('UI_RECEIPT_UNCONFIRMED')};
const check=ok=>{if(!ok)fail()};
const step='combined-qa-linux';
const waves=['ui-cache','ui-resolver','ui-app','ui-dos','ui-linked','ui-filter','ui-bot'];
const good='A'.repeat(16);

function expected(wave){
 check(waves.includes(wave)&&combinedGroups[wave].length===1);
 const [change]=combinedGroups[wave];
 const rows=compileProposal(change),undo=pairedUndo(rows);
 check(same(rows.map(row=>row.command),change.split('\n'))&&rows.length===(wave==='ui-linked'?2:1));
 check(same(inverseLines(rows,undo.join('\n')),undo)&&requireBrowserBatch(wave,change,undo.join('\n'))===true);
 const batches=[{group:wave,index:0,digest:hash(change),samples:Array(4).fill(good),
  history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],
  delivery:['RETAINED','RESTORED'],signOut:true}];
 check(combinedBatches(wave,batches)===true);
 return {version:'17.5.1.6',build:'0.0.25',modules:'apm,asm,ltm',platform:'linux',wave,batches,
  cleanup:true,productionApproved:false,status:'OBSERVED'};
}

function decode(bytes,limit){
 check(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=limit);
 const value=JSON.parse(bytes.toString('utf8'));
 check(bytes.equals(Buffer.from(JSON.stringify(value))));
 return value;
}

function reservation(grant,side,started,finished){
 check(time(grant.issued)&&grant.expires>started+1050000&&finished<grant.expires);
 check(same(Object.keys(grant).sort(),['binding','code','deploymentEnabled','disposableCopies','expires',
  'issued','moduleTrial','moduleWorker','references','schema','scope','service','wizardFixture']));
 validateTrialGrant('workflow94',grant,grant.binding,started);
 const {inventory,journalDigest,pair}=grant.binding;
 check(digest(inventory)&&digest(journalDigest)&&Array.isArray(pair)&&pair.length===2&&
  pair.every(entry=>Array.isArray(entry)&&entry.length===2&&entry.every(digest))&&pair[0][1]!==pair[1][1]);
 combinedWorkerTarget(grant,side,step);
}

// Use raw compact JSON buffers keyed by the part after trial-<grant>-
// and before .json. The last frame is emitted only after isolation release.
export function verifyUiReceipt(grantBytes,side,files){
 try{
  check(arguments.length===3&&['1','2'].includes(side));
  const grant=decode(grantBytes,65536),id=hash(grantBytes);
  const {wave}=grant.moduleWorker,result=expected(wave),key=step+side;
  const stages=['setup','plain-'+good,'traced-'+good,wave+'-0-deploy',wave+'-0-rollback','closing'];
  const frames=[
   [key+'-intent',{step,side,fixture:grant.wizardFixture,wave}],
   ...stages.map((value,i)=>[key+'-stage-'+(i+1),value]),
   [key+'-result',result]
  ];
  check(files&&same(Object.keys(files).sort(),frames.map(([name])=>name).sort()));
  const times=frames.map(([name,value])=>{
   const raw=files[name],{at}=decode(raw,16384);
   check(time(at)&&raw.equals(Buffer.from(JSON.stringify({at,value}))));
   return at;
  });
  const started=times[0],finished=times.at(-1);
  // Two idle controls and a final counter settle before starting Studio.
  check(times.every((at,i)=>!i||at>times[i-1])&&times[2]-times[1]>=25000&&
   times[3]-times[2]>=25000&&times[4]-times[3]>=5000&&id!==grant.code);
  reservation(grant,side,started,finished);
  return {slot:Number(side),disposableCopy:true,grant:id,trial:grant.code,started,finished,
   managementRestored:true,baselineMatched:true,result:{...result,result:'OBSERVED'}};
 }catch{return fail()}
}

// A paired subset describes only the waves present in this report. The
// ordinary origin samples say nothing about filtering or attack prevention.
export function matchesUiReceipts(record){
 try{
  const {trials}=record;
  check(arguments.length===1&&same(record,{version:'1.07',trials})&&
   Array.isArray(trials)&&
   trials.length>0&&trials.length<=waves.length*2&&trials.length%2===0);
  const grants=new Set(),codes=new Set(),seen=new Map();
  let previous=0;
  for(const row of trials){
   const {source,slot,grant,trial,started,finished,result}=row;
   check(commit(source)&&digest(trial)&&[1,2].includes(slot)&&digest(grant)&&grant!==trial&&!grants.has(grant)&&
    time(started)&&time(finished)&&started>previous&&finished-started>55000&&finished-started<2700000);
   const {wave}=result;
   const mask=seen.get(wave)??0;
   check(!(mask&slot)&&same(row,{source,slot,disposableCopy:true,grant,trial,started,finished,
    managementRestored:true,baselineMatched:true,result:{...expected(wave),result:'OBSERVED'}}));
   seen.set(wave,mask|slot);
   grants.add(grant);
   codes.add(trial);
   previous=finished;
  }
  return [...seen.values()].every(mask=>mask===3)&&[...codes].every(id=>!grants.has(id));
 }catch{return false}
}
