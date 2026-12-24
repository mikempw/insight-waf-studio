import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {pairObserver} from './rc88-trial.mjs';
import {readback,namespaces88} from './rc88-readback.mjs';
import {singletonChecks,singletonReference} from './rc88-singletons.mjs';
import {exactFields} from '../lib/incident-review.mjs';

export function validateListing(listing,modules){
 assert.ok(exactFields(listing,['modules','unchanged','namespaces','settings']));
 assert.equal(listing.modules,modules);
 assert.equal(listing.unchanged,true);
 assert.ok(exactFields(listing.namespaces,namespaces88));
 assert.ok(Object.values(listing.namespaces).every(v=>['READABLE','HIDDEN','UNKNOWN'].includes(v)));
 const keys=['ntp','analytics','schedule','sslo'];
 assert.ok(exactFields(listing.settings,[...keys,'analyticsStanza']));
 assert.ok(keys.every(k=>['MATCH','DIFFERENT','UNKNOWN'].includes(listing.settings[k])));
 assert.ok(['EMPTY','NONEMPTY','ABSENT','UNKNOWN'].includes(listing.settings.analyticsStanza));
 // Never assume defaults before submitting even the fixed discard-only batches.
 return keys.every(k=>listing.settings[k]==='MATCH');
}

export async function settingsTrial(host,pins,sockets,anchor,args){
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args,true);
 observe();
 const listings=[readback(...bind(0)),readback(...bind(1))];
 const modules=['asm,ltm','apm,ltm'];
 listings.forEach((r,i)=>validateListing(r,modules[i]));
 const ready=validateListing(listings[0],modules[0]);
 const report=ready?await singletonChecks(...bind(0)):null;
 if(ready)assert.deepEqual(report,singletonReference());
 for(let i=0;i<2;i++)assert.deepEqual(readback(...bind(i)),listings[i]);
 observe();
 return {result:'OBSERVED',purpose:'readback-and-discard',status:'HOLD',
  version:samples[0].version,build:samples[0].build,started:samples[0].started,finished:samples[1].finished,
  evidence:createHash('sha256').update(JSON.stringify(['rc88/settings',samples,listings,report])).digest('hex'),
  listings,report,validationOnly:true,unchanged:true,quarantines:2,
  rollbackVerified:false,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}
