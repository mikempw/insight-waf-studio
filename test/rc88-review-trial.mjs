import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {pairObserver} from './rc88-trial.mjs';
import {parseCorpus,recheck,selectCases} from './ve-corpus.mjs';

const suites=['rc86-asm','rc88-ve','rc87-apm'];
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
export function expectedReviews(){
 return suites.map(key=>{
  const rows=selectCases(key);
  assert.ok(rows.every(r=>!/[\r\0']|\bvcmp\b/i.test(r.text)));
  const transcript=rows.map(r=>r.sha256+' 0 ACCEPTED').concat('UNCHANGED').join('\n');
  return parseCorpus(transcript,key);
 });
}
export function reviewTrial(host,pins,sockets,anchor,args){
 // The same fixed merge declarations also run in the full validation trial.
 // Use its pinned update diagnosis while retaining every raw stability check.
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args,true);
 const expected=expectedReviews();
 const reports=[];
 observe();
 for(const [index,key] of suites.entries()){
  const [transport,binding]=bind(index===2?1:0);
  let result;
  try{result=recheck(transport,key,binding)}
  finally{observe()}
  assert.deepEqual(result,expected[index]);
  reports.push(result);
 }
 return {result:'OBSERVED',status:'HOLD',purpose:'ve-merge',version:samples[0].version,build:samples[0].build,
  started:samples[0].started,finished:samples.at(-1).finished,evidence:hash(['rc88/ve',samples,reports]),
  profiles:samples[0].profiles.map(({modules,reason})=>({modules,reason})),
  reports,unchanged:true,validationOnly:true,quarantines:2,exclusiveWriterProven:false,
  serviceRecoveryVerified:false,rollbackVerified:false,historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
}
