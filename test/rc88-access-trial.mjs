// Noncredential cases only. A successful listing does not establish rollback.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {pairObserver} from './rc88-trial.mjs';
import {readback} from './rc88-readback.mjs';
import {validateListing} from './rc88-settings.mjs';
import {accessChecks,accessExtras,accessReference,accessExtrasReference} from './rc88-access.mjs';

export function failureLabel(error){
 const text=error?.message;
 if(typeof text==='string'&&/^Access (?:url-filter|webtop|typed|caption)\/(?:forward|combined)(?: (?:INITIAL_PROMPT|NO_BATCH|STAGE|SUBMIT(?: [a-fA-F0-9]{8}:[0-9]{1,2} (?:PROFILE|POLICY|OTHER) (?:MISSING|REFERENCE|EXISTS|OTHER))?|DISCARD|RESULT|QUIT|TRAILING|EXIT))? unconfirmed\. Preserve both holds\.$/.test(text))return text;
 if(typeof text==='string'&&/^Access (FILTER|WEBTOP|POLICY|PROFILE|LOG) unavailable\. Preserve both holds\.$/.test(text))return text;
 if(['Access target changed. Preserve both holds.','Access namespace or dependency unavailable. Preserve both holds.',
     'Access readback unavailable. Preserve both holds.'].includes(text))return text;
 return 'Access validation unconfirmed. Preserve both holds.';
}

export function checkPrerequisites(listing){
 validateListing(listing,'apm,ltm');
 for(const family of ['apm profile access','apm resource webtop','apm url-filter']){
  if(listing.namespaces[family]!=='READABLE')throw Error('Access readback unavailable. Preserve both holds.');
 }
}
export async function accessTrial(host,pins,sockets,anchor,args){
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args,true);
 observe();
 const listing=readback(...bind(1));
 checkPrerequisites(listing);
 const reports=[];
 let failure;
 try{
  for(const [run,reference] of [[accessChecks,accessReference],[accessExtras,accessExtrasReference]]){
   const expected=reference();
   const result=await run(...bind(1));
   assert.deepEqual(result,expected);
   reports.push(result);
  }
 }catch(error){failure=error}
 assert.deepEqual(readback(...bind(1)),listing);
 observe();
 if(failure)throw failure;
 return {result:'OBSERVED',purpose:'access-discard',status:'HOLD',
  version:samples[0].version,build:samples[0].build,started:samples[0].started,finished:samples[1].finished,
  evidence:createHash('sha256').update(JSON.stringify(['rc88/access',samples,listing,reports])).digest('hex'),
  listing,reports,validationOnly:true,unchanged:true,quarantines:2,
  rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}
