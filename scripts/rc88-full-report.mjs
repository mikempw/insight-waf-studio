// Offline readback of the attended receipts. Validate all labels, input
// digests and forecasts. Receipt hashes are consistency checks, not signatures.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {fullForecast} from '../test/rc88-full-trial.mjs';
import {checkRecorded} from './rc88-predict.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {lookupMcpd} from '../public/rc88-mcpd-index.mjs';
import {pairedLookup} from '../public/rc88-paired.mjs';

const hash=b=>createHash('sha256').update(b).digest('hex');
const engine=hash(readFileSync('offline/bin/linux-x86_64/bigip-offline'));
const stable=x=>JSON.stringify(x,null,2)+'\n';
const file=part=>'test/rc88-full-live-'+part+'.json';
export async function inspectPart(part){
 const raw=readFileSync(file(part),'utf8').replaceAll('\r\n','\n');
 const r=JSON.parse(raw);
 assert.equal(stable(r),raw);
 checkRecorded(r,engine,await fullForecast(part));
 const cases=selectCases('rc88-full-asm-'+part);
 const observations=[];
 for(const [i,{modules}] of r.profiles.entries()){
  const baselineSha256=hash(modeledBaseline(modules));
  for(const [ordinal,{text,sha256,index}] of cases.entries()){
   const [exit,native,...codes]=r.reports[i][ordinal];
   const query={modules,version:r.version,build:r.build,proposalSha256:sha256,baselineSha256};
   const archived=lookupMcpd(query),previous=pairedLookup(query);
   const template=text.includes('@EPHEMERAL@');
   const conflict=ref=>!!ref&&(ref.template!==template||ref.native!==native);
   const earlierCodes=[...new Set([archived,previous].flatMap(ref=>ref?.codes??[]))].filter(code=>!codes.includes(code));
   observations.push({index,modules,sha256,template,exit,native,codes,strict:r.predictions[i][ordinal],
    archived:!!archived,previous:!!previous,earlierCodes,conflict:conflict(archived)||conflict(previous)});
  }
 }
 return {part,started:r.started,finished:r.finished,evidence:r.evidence,worker:r.worker,digest:hash(raw),observations};
}
export function summarize(rows){
 const tally={ACCEPTED:[0,0,0],MCPD_REJECTED:[0,0,0],SYNTAX_REJECTED:[0,0,0],INPUT_REJECTED:[0,0,0],
  APM_LOG_WARNING:[0,0,0],MONITOR_WARNING:[0,0,0],INCONCLUSIVE:[0,0,0]};
 const unsafe=[],falseFailures=[],unknown=[],drift=[],codeChanges=[];
 for(const {index,strict,native,conflict,codes,earlierCodes} of rows){
  tally[native][['PASS','FAIL','REVIEW'].indexOf(strict)]++;
  if(strict==='PASS'&&native!=='ACCEPTED')unsafe.push(index);
  if(strict==='FAIL'&&native==='ACCEPTED')falseFailures.push(index);
  if(native==='INCONCLUSIVE')unknown.push(index);
  if(conflict)drift.push(index);
  if(earlierCodes.length)codeChanges.push({index,earlierCodes,codes});
 }
 return {cases:rows.length,templates:rows.filter(r=>r.template).length,
  archived:rows.filter(r=>r.archived).length,previous:rows.filter(r=>r.previous).length,
  strictColumns:['PASS','FAIL','REVIEW'],tally,unsafe,falseFailures,unknown,drift,codeChanges};
}
export async function report(){
 const receipts=[],rows=[];
 for(let i=0;i<7;i++){
  const {observations,...receipt}=await inspectPart(i);
  assert.ok(!i||receipt.started>receipts.at(-1).finished);
  receipts.push(receipt);rows.push(...observations);
 }
 assert.equal(new Set(receipts.map(r=>r.evidence)).size,7);
 assert.equal(new Set(receipts.map(r=>r.worker)).size,1);
 assert.equal(rows.length,2706);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,1353);
 const groups=Object.groupBy(rows,r=>r.modules);
 const profiles={};
 for(const modules of ['asm,ltm','apm,ltm']){
  const list=groups[modules];
  assert.equal(list.length,1353);
  assert.equal(new Set(list.map(r=>r.sha256)).size,1353);
  assert.ok(list.every((r,i)=>r.index===i));
  profiles[modules]=summarize(list);
 }
 const different=[];
 for(const [i,a] of groups['asm,ltm'].entries()){
  const b=groups['apm,ltm'][i];
  assert.equal(a.sha256,b.sha256);
  if(a.native!==b.native||a.codes.join()!==b.codes.join())different.push(i);
 }
 return {report:{version:'17.5.1.6',build:'0.0.25',engine,receipts,profiles,different,
  validationOnly:true,rollbackVerified:false,deploymentEnabled:false},rows};
}
if(import.meta.main){
 const mode=process.argv[2];
 if(/^[0-6]$/.test(mode)){
  const {observations,...meta}=await inspectPart(Number(mode));
  console.log(JSON.stringify({...meta,profiles:Object.values(Object.groupBy(observations,r=>r.modules)).map(summarize)}));
 }else{
  assert.ok(mode===undefined||mode==='--write');
  const {report:summary}=await report();
  const path='test/rc88-full-report.json';
  if(mode==='--write')writeFileSync(path,stable(summary));
  else assert.equal(readFileSync(path,'utf8').replaceAll('\r\n','\n'),stable(summary));
  console.log(JSON.stringify(summary.profiles));
 }
}
