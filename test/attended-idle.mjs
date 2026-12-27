// No-change control. Only the isolated client sends HTTP requests. Neither
// successful nor failed requests are retried or used as warm-up traffic.
import {setTimeout as wait} from 'node:timers/promises';
import {wizardHttp} from './attended-http.mjs';

export async function idleTrial(guest,client,confirm,ref,stage){
 const intervals=[15,20,25,35],samples=[],elapsedMs=[];
 function measure(seconds,phase){
   const label='idle-'+seconds+'-'+phase;
   stage(label);
   const sample=wizardHttp(client,stage);
   samples.push(sample);
   stage(label+'-'+sample);
   if(sample!=='A'.repeat(16))throw Error('SERVICE');
 }
 for(const seconds of intervals){
   await confirm();
   measure(seconds,'before');
   const start=performance.now();
   await wait(seconds*1000);
   await confirm();
   elapsedMs.push(Math.round(performance.now()-start));
   measure(seconds,'after');
 }
 return {productionApproved:false,status:'OBSERVED',modules:ref.modules,samples,intervals,elapsedMs};
}
