// Physical origin and current management lock are checked again by
// isolatedModule. The nested scope cannot replace either original reference.
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
const check=x=>{if(!x)throw Error('MODULE_SCOPE')};
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export const qualifiedProfile='afm,asm,avr,gtm,ltm';
export function moduleScope(side,step,ref,fixtures){
 return hash(JSON.stringify(['106/module-copy',side,step,ref,qualifiedProfile,fixtures]));
}
export function moduleTarget(grant,side,step,fixtures){
 check(['1','2'].includes(side)&&['module-provision','module-survey'].includes(step)&&digest(fixtures));
 const index=+side-1;
 const {references,moduleTrial:ref}=grant;
 check(grant.scope==='workflow94'&&grant.deploymentEnabled===false&&grant.disposableCopies===false&&
  !Object.hasOwn(grant,'platformTrial')&&!Object.hasOwn(grant,'cleanup')&&
  Array.isArray(references)&&references.length===2&&ref?.disposableCopy===true);
 const original=references[index];
 const {boot,config,point,running,saved}=ref;
 check(original.name==='F5BIGIP'+side&&original.modules===['asm,ltm','apm,ltm'][index]&&
  original.disposableCopy===undefined&&[boot,config,point,running,saved].every(digest));
 const modules=step==='module-provision'?original.modules:qualifiedProfile;
 check(same(ref,{name:original.name,target:original.target,modules,disposableCopy:true,boot,config,point,running,saved}));
 for(const r of references)check(r.boot!==boot&&r.config!==config&&r.point!==point);
 if(step==='module-provision')check(saved===original.saved);
 check(grant.wizardFixture===moduleScope(side,step,ref,fixtures));
 return ref;
}
