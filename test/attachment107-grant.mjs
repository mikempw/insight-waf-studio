// Nested scope only. validateTrialGrant and isolatedModule must separately
// check enrollment, expiration, copy origin and the active management lock.
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';

const check=ok=>{if(!ok)throw Error('ATTACHMENT_SCOPE')};
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const profiles=['asm,ltm','apm,ltm'];
function reference(ref,index,copy){
 check(ref&&typeof ref==='object');
 const {target,boot,config,point,running,saved}=ref;
 check([target,boot,config,point,running,saved].every(digest)&&same(ref,{
  name:'F5BIGIP'+(index+1),target,modules:profiles[index],boot,config,point,running,saved,
  ...(copy?{disposableCopy:true}:{})
 }));
}

export function attachmentScope(side,step,ref,fixture){
 check(arguments.length===4&&['1','2'].includes(side)&&step==='attachment-lifecycle'&&digest(fixture));
 reference(ref,Number(side)-1,true);
 return hash(JSON.stringify(['107/attachment-copy',side,step,ref,fixture]));
}

export function attachmentTarget(grant,side,step,fixture){
 check(arguments.length===4&&grant?.scope==='workflow94'&&grant.deploymentEnabled===false&&
  grant.disposableCopies===false&&!Object.hasOwn(grant,'moduleWorker')&&
  !Object.hasOwn(grant,'platformTrial')&&!Object.hasOwn(grant,'cleanup'));
 const {references,moduleTrial:ref}=grant;
 check(grant.wizardFixture===attachmentScope(side,step,ref,fixture));
 check(Array.isArray(references)&&references.length===2);
 for(const [i,original] of references.entries())reference(original,i,false);
 for(const field of ['target','boot','config','point'])check(references[0][field]!==references[1][field]);
 const original=references[Number(side)-1];
 check(ref.target===original.target&&ref.saved===original.saved);
 // A reboot on the isolated disk may change the running configuration.
 // Its exact digest is part of the scope. No saved edit is permitted.
 for(const field of ['boot','config','point'])check(references.every(r=>r[field]!==ref[field]));
 return ref;
}
