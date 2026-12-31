// Physical origin and current management lock are checked again by
// isolatedModule. The nested scope cannot replace either original reference.
import {isDeepStrictEqual as same} from 'node:util';
import {posix} from 'node:path';
import {hash} from '../lib/live-verify.mjs';
import {qaScope} from './qa106.mjs';
import {trialProfile} from './profile107.mjs';
const check=x=>{if(!x)throw Error('MODULE_SCOPE')};
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export const qualifiedProfile='afm,asm,avr,gtm,ltm';
export function moduleScope(side,step,ref,fixtures){
 return hash(JSON.stringify(['106/module-copy',side,step,ref,qualifiedProfile,fixtures]));
}
export function moduleTarget(grant,side,step,fixtures){
 check(['1','2'].includes(side)&&['module-provision','module-survey','report-survey','report-lifecycle'].includes(step)&&digest(fixtures)&&
  !Object.hasOwn(grant,'moduleWorker'));
 return target(grant,side,step,moduleScope(side,step,grant.moduleTrial,fixtures));
}
export const moduleWave=wave=>['global','firewall','reports'].includes(wave);
export function moduleWorkerScope(side,step,ref,spec){
 check(['1','2'].includes(side)&&spec&&Object.getPrototypeOf(spec)===Object.prototype&&
  same(Object.keys(spec).sort(),['child','folder','node','platform','side','storage','wave']));
 const {wave,platform,folder,storage,node,child}=spec;
 check(moduleWave(wave)&&['linux','docker','win32'].includes(platform)&&step==='module-qa-'+platform&&spec.side===side);
 for(const path of [folder,storage,node,child]){
  check(typeof path==='string'&&path.length<=4096&&path.startsWith('/')&&!/[\0-\x1f\\]/.test(path)&&
   path.split('/').slice(1).every(s=>s&&s!=='.'&&s!=='..'));
 }
 check(child.endsWith('/qa106-child.mjs')&&node.endsWith(platform==='win32'?'/node.exe':'/node'));
 if(platform==='win32')check(/^\/mnt\/[a-z]\//.test(storage)&&node===posix.join(folder,'node.exe')&&
  child===posix.join(folder,'..','qa106-child.mjs'));
 const batch=qaScope(platform,wave);
 check(digest(batch));
 return moduleScope(side,step,ref,hash(JSON.stringify([batch,spec])));
}
export function moduleWorkerTarget(grant,side,step){
 check(Object.hasOwn(grant,'moduleTrial')&&Object.hasOwn(grant,'moduleWorker')&&digest(grant.code));
 return target(grant,side,step,moduleWorkerScope(side,step,grant.moduleTrial,grant.moduleWorker));
}
export function combinedScope(side,step,ref,fixtures){
 check(['1','2'].includes(side)&&['combined-provision','combined-survey','cache-lifecycle','resolver-lifecycle','app-lifecycle','dos-lifecycle','linked-lifecycle'].includes(step)&&digest(fixtures));
 return hash(JSON.stringify(['107/module-copy',side,step,ref,trialProfile,fixtures]));
}
export function combinedTarget(grant,side,step,fixtures){
 check(!Object.hasOwn(grant,'moduleWorker'));
 return target(grant,side,step,combinedScope(side,step,grant.moduleTrial,fixtures),trialProfile);
}
// Validate isolated copies on their original profiles. These two merge
// fixtures never reprovision either VE or accept a caller-supplied file.
export function fileScope107(side,step,ref,fixture){
 check(['1','2'].includes(side)&&['rule-lifecycle','template-lifecycle'].includes(step)&&digest(fixture)&&
  ref?.modules===['asm,ltm','apm,ltm'][+side-1]&&ref.disposableCopy===true);
 return hash(JSON.stringify(['107/file-copy',side,step,ref,fixture]));
}
export function fileTarget107(grant,side,step,fixture){
 check(!Object.hasOwn(grant,'moduleWorker'));
 const ref=target(grant,side,step,fileScope107(side,step,grant.moduleTrial,fixture),grant.moduleTrial.modules);
 check(ref.saved===grant.references[+side-1].saved);
 return ref;
}
export function carrierScope(side,step,ref,fixture){
 check(['1','2'].includes(side)&&['carrier-provision','carrier-restore','lsn-lifecycle','napt-lifecycle'].includes(step)&&digest(fixture));
 return hash(JSON.stringify(['107/carrier',side,step,ref,fixture]));
}
export function carrierTarget(grant,side,step,fixture){
 check(!Object.hasOwn(grant,'moduleWorker'));
 return target(grant,side,step,carrierScope(side,step,grant.moduleTrial,fixture),'cgnat,ltm');
}
export function fraudScope(side,step,ref,fixture){
 check(['1','2'].includes(side)&&['fraud-provision','fraud-restore','fps-lifecycle'].includes(step)&&digest(fixture));
 return hash(JSON.stringify(['107/fraud',side,step,ref,fixture]));
}
export function fraudTarget(grant,side,step,fixture){
 check(!Object.hasOwn(grant,'moduleWorker'));
 return target(grant,side,step,fraudScope(side,step,grant.moduleTrial,fixture),'fps,ltm');
}
export function requestCopyScope(side,step,ref,fixture){
 check(arguments.length===4&&['1','2'].includes(side)&&step==='request-lifecycle'&&
  ref?.name==='F5BIGIP'+side&&ref.modules==='apm,ltm'&&ref.disposableCopy===true&&digest(fixture));
 return hash(JSON.stringify(['107/request-copy',side,step,ref,fixture]));
}
export function requestCopyTarget(grant,side,step,fixture){
 check(arguments.length===4&&!Object.hasOwn(grant,'moduleWorker'));
 const ref=target(grant,side,step,requestCopyScope(side,step,grant.moduleTrial,fixture),'apm,ltm');
 if(side==='2')check(ref.saved===grant.references[1].saved);
 return ref;
}
// Row 20 may use an APM/LTM copy of the ASM-based first VE only.
// Reversing the profile is a separate observed, isolated operation.
export function apmScope(side,step,ref,fixture){
 check(arguments.length===4&&side==='1'&&['apm-provision','apm-restore'].includes(step)&&
  ref?.name==='F5BIGIP1'&&ref.disposableCopy===true&&digest(fixture)&&
  ref.modules===(step==='apm-provision'?'asm,ltm':'apm,ltm'));
 return hash(JSON.stringify(['107/apm-provision-copy',side,step,ref,fixture]));
}
export function apmTarget(grant,side,step,fixture){
 check(arguments.length===4&&!['moduleWorker','apmIssued','apmRequest','asmIssued','asmRequest'].some(k=>Object.hasOwn(grant,k)));
 const ref=target(grant,side,step,apmScope(side,step,grant.moduleTrial,fixture),'apm,ltm');
 const [a,b]=grant.references;
 check(b.name==='F5BIGIP2'&&b.modules==='apm,ltm'&&!Object.hasOwn(b,'disposableCopy')&&
  ['target','boot','point','config'].every(k=>digest(a[k])&&digest(b[k])&&a[k]!==b[k])&&
  (step==='apm-provision'||ref.running!==a.running));
 return ref;
}
export function asmScope(side,step,ref,fixture){
 check(arguments.length===4&&side==='2'&&['asm-provision','asm-restore'].includes(step)&&
  ref?.name==='F5BIGIP2'&&ref.disposableCopy===true&&digest(fixture)&&
  ref.modules===(step==='asm-provision'?'apm,ltm':'asm,ltm'));
 return hash(JSON.stringify(['107/asm-provision-copy',side,step,ref,fixture]));
}
export function asmTarget(grant,side,step,fixture){
 check(arguments.length===4&&!['moduleWorker','asmIssued','asmRequest'].some(k=>Object.hasOwn(grant,k)));
 const ref=target(grant,side,step,asmScope(side,step,grant.moduleTrial,fixture),'asm,ltm');
 const [a,b]=grant.references;
 check(a.name==='F5BIGIP1'&&a.modules==='asm,ltm'&&!Object.hasOwn(a,'disposableCopy')&&
  ['target','boot','point','config'].every(k=>digest(a[k])&&digest(b[k])&&a[k]!==b[k])&&
  (step==='asm-provision'||ref.running!==b.running));
 return ref;
}
export function routingScope(side,step,ref,fixture){
 check(arguments.length===4&&['1','2'].includes(side)&&['routing-provision','routing-restore','link-lifecycle','listener-survey','listener-lifecycle','udp-lifecycle'].includes(step)&&
  ref?.name==='F5BIGIP'+side&&ref.disposableCopy===true&&digest(fixture));
 return hash(JSON.stringify(['107/routing',side,step,ref,fixture]));
}
export function routingTarget(grant,side,step,fixture){
 check(arguments.length===4&&!Object.hasOwn(grant,'moduleWorker'));
 return target(grant,side,step,routingScope(side,step,grant.moduleTrial,fixture),'gtm,ltm');
}
// Only the original ASM+LTM profile on the first VE. Never stage from
// another module trial, a different startup pair or the original disk.
export function levelScope107(side,step,ref,fixture){
 check(arguments.length===4&&side==='1'&&step==='level-lifecycle'&&digest(fixture)&&
  ref?.name==='F5BIGIP1'&&ref.modules==='asm,ltm'&&ref.disposableCopy===true);
 return hash(JSON.stringify(['107/asm-existing-level',side,step,ref,fixture]));
}
export function levelTarget107(grant,side,step,fixture){
 check(arguments.length===4&&!Object.hasOwn(grant,'moduleWorker'));
 const ref=target(grant,side,step,levelScope107(side,step,grant.moduleTrial,fixture),'asm,ltm');
 check(ref.saved===grant.references[0].saved&&ref.running===grant.references[0].running);
 return ref;
}
function target(grant,side,step,fixture,after=qualifiedProfile){
 const index=+side-1;
 const {references,moduleTrial:ref}=grant;
 check(grant.scope==='workflow94'&&grant.deploymentEnabled===false&&grant.disposableCopies===false&&
  !Object.hasOwn(grant,'platformTrial')&&!Object.hasOwn(grant,'cleanup')&&
  Array.isArray(references)&&references.length===2&&ref?.disposableCopy===true);
 const original=references[index];
 const {boot,config,point,running,saved}=ref;
 check(original.name==='F5BIGIP'+side&&original.modules===['asm,ltm','apm,ltm'][index]&&
  original.disposableCopy===undefined&&[boot,config,point,running,saved].every(digest));
 const provisioning=['module-provision','combined-provision','carrier-provision','fraud-provision','routing-provision','asm-provision','apm-provision'].includes(step);
 const modules=provisioning?original.modules:after;
 check(same(ref,{name:original.name,target:original.target,modules,disposableCopy:true,boot,config,point,running,saved}));
 for(const r of references)check(r.boot!==boot&&r.config!==config&&r.point!==point);
 if(provisioning)check(saved===original.saved);
 check(grant.wizardFixture===fixture);
 return ref;
}
