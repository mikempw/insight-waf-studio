// Attended QA on the disposable module copies only. No arbitrary command,
// collision vector or choice of provisioning profile enters an exercise.
import {posix} from 'node:path';
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {carrierRow,carrierUndo} from '../lib/carrier107.mjs';
import {protectionRow,protectionUndo} from '../lib/protection107.mjs';
import {combinedVectors} from './module106-survey.mjs';
import {trialProfile,originals} from './profile107.mjs';

const check=ok=>{if(!ok)throw Error('COMBINED_SCOPE')};
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
export const combinedProfile=trialProfile;
check(combinedProfile==='apm,asm,cgnat,fps,ltm,pem');
const survey=combinedVectors();
function group(...ids){
 return Object.freeze(ids.map(id=>{
  const matches=survey.filter(entry=>entry[0]===id);
  check(matches.length===1);
  const [,forward,inverse]=matches[0];
  check(forward.length===1&&inverse.length===1);
  const protection=id==='filter'||id==='bot-strict';
  const row=(protection?protectionRow:carrierRow)(forward[0]);
  check(row?.create===true&&row.extension===true&&row.command===forward[0]&&
   (protection?protectionUndo:carrierUndo)(row,inverse[0]));
  return row.command;
 }));
}
// Every proposal is committed and rolled back separately. In particular,
// the two LSN proposals intentionally use the same pool name. A one-item
// diagnostic wave needs a new grant and cannot complete a family wave.
export const combinedGroups=Object.freeze({
 protection:group('filter','bot-strict'),carrier:group('lsn','napt','pem'),fraud:group('fraud'),
 'only-filter':group('filter'),'only-bot-strict':group('bot-strict'),
 'only-lsn':group('lsn'),'only-napt':group('napt'),'only-pem':group('pem')
});
export const combinedWave=wave=>typeof wave==='string'&&Object.hasOwn(combinedGroups,wave);
export function combinedBatchScope(platform,wave){
 check(['win32','linux','docker'].includes(platform)&&combinedWave(wave));
 return hash(JSON.stringify([platform,wave,[combinedGroups[wave]]]));
}
export function combinedWorkerScope(side,step,ref,spec){
 check(['1','2'].includes(side)&&ref?.disposableCopy===true&&ref.modules===combinedProfile&&
  ref.name==='F5BIGIP'+side&&same(Object.keys(ref).sort(),['boot','config','disposableCopy','modules','name','point','running','saved','target'])&&
  [ref.boot,ref.config,ref.point,ref.running,ref.saved,ref.target].every(digest));
 check(spec&&Object.getPrototypeOf(spec)===Object.prototype&&
  same(Object.keys(spec).sort(),['child','folder','node','platform','side','storage','wave']));
 const {wave,platform,folder,storage,node,child}=spec;
 const batch=combinedBatchScope(platform,wave);
 check(step==='combined-qa-'+platform&&side===spec.side);
 for(const path of [folder,storage,node,child]){
  check(typeof path==='string'&&path.length<=4096&&path.startsWith('/')&&!/[\0-\x1f\\]/.test(path)&&
   path.split('/').slice(1).every(s=>s&&s!=='.'&&s!=='..'));
 }
 check(child.endsWith('/qa106-child.mjs')&&node.endsWith(platform==='win32'?'/node.exe':'/node'));
 if(platform==='win32')check(/^\/mnt\/[a-z]\//.test(storage)&&node===posix.join(folder,'node.exe')&&
  child===posix.join(folder,'..','qa106-child.mjs'));
 return hash(JSON.stringify(['107/module-copy',side,step,ref,combinedProfile,hash(JSON.stringify([batch,spec]))]));
}
export function combinedWorkerTarget(grant,side,step){
 check(grant?.scope==='workflow94'&&grant.deploymentEnabled===false&&grant.disposableCopies===false&&digest(grant.code)&&
  Object.hasOwn(grant,'moduleTrial')&&Object.hasOwn(grant,'moduleWorker')&&
  !Object.hasOwn(grant,'platformTrial')&&!Object.hasOwn(grant,'cleanup'));
 const {moduleTrial:ref,moduleWorker:spec,references}=grant;
 check(grant.wizardFixture===combinedWorkerScope(side,step,ref,spec));
 check(Array.isArray(references)&&references.length===2&&references[0].target!==references[1].target);
 for(const [index,original] of references.entries()){
  check(original.name==='F5BIGIP'+(index+1)&&original.modules===originals[index]&&!Object.hasOwn(original,'disposableCopy')&&
   [original.boot,original.config,original.point,original.target].every(digest)&&
   original.boot!==ref.boot&&original.config!==ref.config&&original.point!==ref.point);
 }
 check(references[Number(side)-1].target===ref.target);
 return ref;
}
export function combinedBatches(wave,batches){
 check(combinedWave(wave)&&same(batches,combinedGroups[wave].map((command,index)=>({
  group:wave,index,digest:hash(command),samples:Array(4).fill('A'.repeat(16)),
  history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'],replayRejected:true
 }))));
 return true;
}

// Keep the pure registry usable by qa106 without importing its launcher
// during module initialization. The shared runner owns the exact fixture
// CLOSE handshake and verifies the effective qaScope before setup.
export async function combinedExercise(guest,client,confirm,ref,stage,spec){
 check(arguments.length===6);
 const runner=await import('./module106-exercise.mjs');
 return runner.combinedExercise(guest,client,confirm,ref,stage,spec);
}
