// Fixed F5BIGIP2 level exercise after a closed ASM provisioning request.
// The controller owns the reference files. Callers cannot supply a path.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {hash} from '../lib/live-verify.mjs';
import {asmTarget} from './module106-grant.mjs';
import {asmCommands,asmFixture} from './module106-provision.mjs';

const check=ok=>{if(!ok)throw Error('LEVEL_SECOND_PREREQUISITE')};
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const stamp=n=>Number.isSafeInteger(n)&&n>0;
const exact=(o,list)=>check(Object.getPrototypeOf(o)===Object.prototype&&same(Reflect.ownKeys(o).sort(),list.split(' ').sort()));
const fields='scope schema issued expires disposableCopies code service deploymentEnabled binding references moduleTrial wizardFixture';
function decode(b){
 check(Buffer.isBuffer(b)&&b.length>0&&b.length<=16384);
 const v=JSON.parse(b);
 check(b.equals(Buffer.from(JSON.stringify(v))));
 return v;
}
export function secondLevelScope107(side,step,ref,fixture,asmRequest){
 check(arguments.length===5&&side==='2'&&step==='level-lifecycle'&&digest(fixture)&&digest(asmRequest)&&
  ref?.name==='F5BIGIP2'&&ref.disposableCopy===true&&ref.modules==='asm,ltm'&&
  [ref.target,ref.config,ref.boot,ref.point,ref.running,ref.saved].every(digest));
 exact(ref,'name modules disposableCopy target config boot point running saved');
 return hash(JSON.stringify(['107/asm-after-provision-level',side,step,ref,fixture,asmRequest]));
}
export function secondLevelTarget107(grant,side,step,fixture,proof){
 check(arguments.length===5&&side==='2'&&step==='level-lifecycle');
 exact(grant,fields+' asmIssued asmRequest');
 exact(proof,'closed intent result');
 const {moduleTrial:ref,asmRequest,asmIssued}=grant;
 check(grant.wizardFixture===secondLevelScope107(side,step,ref,fixture,asmRequest)&&stamp(asmIssued));
 const prior=decode(proof.closed),intent=decode(proof.intent),result=decode(proof.result);
 exact(prior,fields);
 check(asmRequest===hash(proof.closed)&&asmIssued===prior.issued&&prior.code===grant.code&&
  same(prior.references,grant.references)&&same(prior.binding,grant.binding));
 validateTrialGrant('workflow94',grant,grant.binding,grant.issued);
 validateTrialGrant('workflow94',prior,grant.binding,intent.at);
 validateTrialGrant('workflow94',prior,grant.binding,result.at);
 const origin=asmTarget(prior,side,'asm-provision',asmFixture(prior.moduleTrial,'asm-provision'));
 // The original APM copy may re-encrypt unrelated material at first boot.
 // It must still be the identical reserved copy in the same boot, and the
 // fresh ASM baseline must include its own exact running and startup pair.
 check(same(ref,{...origin,modules:'asm,ltm',running:ref.running,saved:ref.saved})&&
  ref.running!==origin.running&&ref.running!==grant.references[1].running);
 check(stamp(intent.at)&&intent.at+660000<prior.expires&&intent.at<result.at&&result.at<grant.issued&&
  grant.issued-result.at<2700000&&same(intent,{at:intent.at,value:{step:'asm-provision',side,fixture:prior.wizardFixture}}));
 const {forward,inverse}=asmCommands(side,'asm-provision');
 check(same(result,{at:result.at,value:{result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',
  prior:'apm,ltm',requested:'asm,ltm',forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),
  validatedAndDiscarded:3,provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false}}));
 return ref;
}
export function priorLevel107(grant,side,step,fixture,root){
 check(arguments.length===5&&side==='2'&&step==='level-lifecycle'&&stamp(grant.asmIssued)&&digest(grant.asmRequest));
 const prefix=root+'/trial-'+grant.asmRequest+'-asm-provision2-';
 const proof={closed:readFileSync('/etc/insight-studio/workflow94.'+grant.asmIssued+'.closed'),
  intent:readFileSync(prefix+'intent.json'),result:readFileSync(prefix+'result.json')};
 return secondLevelTarget107(grant,side,step,fixture,proof);
}
