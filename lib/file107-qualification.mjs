// Admission is limited to fixed detached files, never caller-provided text.
// The enrolled controller separately verifies its target and recovery path.
import {qualifiedRequest} from './request107-qualification.mjs';
import {qualifiedLink} from './link107-qualification.mjs';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {pairedFileFamilies,file107Entries} from '../public/file-scope107.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
const pin='9bf7856901b24abafdab273c843191ad3c7ea636b06f1d7b7c5d7fd854f37243';
const fpsPin='2eb203cc50a32f24bab1cf8d89ffb00efc86b52d6abcaa890856b4700b3eade8';
const carrierPin='5fb4c611d59045ac6a534dc971a3447f4a6282427ce2a007dd1ee05ad3feec57';
const check=ok=>{if(!ok)throw Error('FILE107_UNQUALIFIED')};
export function qualifiedFile(family,merge,undo){
 check(pairedFileFamilies.includes(family));
 const entry=file107Entries.find(e=>e.family===family);
 check(merge===entry.merge&&undo===entry.undo);
 if(family==='request')return qualifiedRequest(merge,undo);
 if(family==='link')return qualifiedLink(merge,undo);
 const carrier=family==='lsn'||family==='napt';
 const fps=family==='fps';
 if(fps)check(/^[a-f0-9]{64}$/.test(fpsPin));
 const path=fps?'../evidence/fps-107-live.json':carrier?'../evidence/carrier-107-live.json':'../evidence/file-107-live.json';
 const text=readFileSync(new URL(path,import.meta.url),'utf8').replaceAll('\r\n','\n');
 check(hash(text)===(fps?fpsPin:carrier?carrierPin:pin));
 const record=JSON.parse(text);
 check(record.version==='1.07'&&(!fps||record.trials.length===2));
 const trials=record.trials.filter(t=>t.result.family===family).sort((a,b)=>a.slot-b.slot);
 check(trials.length===2&&trials[0].grant!==trials[1].grant);
 for(const [i,t] of trials.entries()){
  const r=t.result;
  if(fps)check(/^[a-f0-9]{64}$/.test(t.grant)&&[t.grantClosed,t.managementRestored,t.baselineMatched,
   t.disposableCopy,r.disposableCopy,r.cleanup].every(value=>value===true));
  check(t.slot===i+1&&t.grantClosed&&t.managementRestored&&t.baselineMatched&&t.disposableCopy&&
   r.result==='OBSERVED'&&r.disposableCopy&&r.cleanup&&r.status==='RESTORED'&&r.version==='17.5.1.6'&&
   r.build==='0.0.25'&&r.modules===(fps?'fps,ltm':carrier?'cgnat,ltm':['asm,ltm','apm,ltm'][i])&&r.proposal===hash(merge)&&r.inverse===hash(undo)&&
   r.missingDelete==='REJECTED 01020036:3'&&r.postStateInverse==='CLEAN'&&r.combined==='MERGE_ONLY'&&
   same(r.events,['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'])&&
   r.productionApproved===false&&r.deploymentEnabled===false&&r.trafficVerified===false);
 }
 return true;
}
