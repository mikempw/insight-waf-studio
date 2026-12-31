// Fixed F5BIGIP2 level exercise after a closed ASM provisioning request.
// The controller owns the reference files. Callers cannot supply a path.
import {readFileSync} from 'node:fs';
import {protectedFile} from '../lib/rc88-saved-config.mjs';
import {levelBootProbe107} from './level107-boot-probe.mjs';
import {compareOriginal107} from './original107-comparison.mjs';
import {isDeepStrictEqual as same} from 'node:util';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
import {hash} from '../lib/live-verify.mjs';
import {asmTarget} from './module106-grant.mjs';
import {asmCommands,asmFixture} from './module106-provision.mjs';

const check=ok=>{if(!ok)throw Error('LEVEL_PREBOOT_PREREQUISITE')};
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
// Only the supervisor may supply private observations. Compare the full
// captures, including the original running and saved digests. The narrow
// diagnostic classification is used only *between* the two preparations.
// The guest always binds the raw post-boot baseline throughout the trial.
function checkBoot(grant,proof,origin,started){
 exact(proof,'before request after');
 const {before,request,after}=proof;
 const {moduleTrial:ref,references}=grant;
 check([before,after].every(a=>Array.isArray(a)&&a.length===2));
 const prepared=before[0].ref;
 check(same(prepared,{...origin,modules:'asm,ltm',running:prepared.running,saved:prepared.saved})&&
  prepared.saved!==origin.saved&&prepared.running!==origin.running&&prepared.running!==references[1].running);
 check(same(ref,{...prepared,boot:ref.boot,running:ref.running})&&ref.boot!==prepared.boot&&
  references.every(r=>ref.boot!==r.boot)&&ref.running!==origin.running&&ref.running!==references[1].running);
 check(same(request,{at:request.at,action:'REBOOT',result:'REQUESTED',target:origin.target,
  boot:origin.boot,config:origin.config,point:origin.point}));
 const times=[started,before[0].at,before[1].at,request.at,after[0].at,after[1].at,grant.issued];
 check(times.every((at,i)=>stamp(at)&&(!i||at>times[i-1])));
 const samples=(rows,current)=>{
  const probe=hash(levelBootProbe107(current,origin.saved));
  return rows.map(c=>{
   check(same(c,{at:c.at,ref:current,probe,rows:c.rows,protectedKeys:c.protectedKeys,
    gtm:before[0].gtm,prompt:'Active',ready:true,nominal:true})&&
    [0,1].includes(c.protectedKeys)&&c.protectedKeys===before[0].protectedKeys&&
    (c.gtm==='ABSENT'||digest(c.gtm))&&c.rows.raw===current.running);
   return {boot:current.boot,rows:c.rows};
  });
 };
 const result=compareOriginal107(samples(before,prepared),samples(after,ref));
 const stable={stability:'STABLE',startup:'STABLE',startupRows:[]};
 check(same(result.before,stable)&&same(result.after,stable));
 if(prepared.running===ref.running)check(result.classification==='SAME'&&same(result.changedRows,[]));
 else check(before[0].protectedKeys===1&&result.classification==='PROTECTED_FIELDS_ONLY'&&
  same(result.changedRows,['raw','sslKeys']));
}
export function prebootLevelScope107(side,step,ref,fixture,asmRequest,asmBootProof){
 check(arguments.length===6&&side==='2'&&step==='level-lifecycle'&&digest(fixture)&&digest(asmRequest)&&digest(asmBootProof)&&
  ref?.name==='F5BIGIP2'&&ref.disposableCopy===true&&ref.modules==='asm,ltm'&&
  [ref.target,ref.config,ref.boot,ref.point,ref.running,ref.saved].every(digest));
 exact(ref,'name modules disposableCopy target config boot point running saved');
 return hash(JSON.stringify(['107/asm-preboot-level',side,step,ref,fixture,asmRequest,asmBootProof]));
}
export function prebootLevelTarget107(grant,side,step,fixture,proof){
 check(arguments.length===5&&side==='2'&&step==='level-lifecycle');
 exact(grant,fields+' asmIssued asmRequest asmBootProof');
 exact(proof,'closed intent result boot');
 const {moduleTrial:ref,asmRequest,asmIssued,asmBootProof}=grant;
 check(Buffer.isBuffer(proof.boot)&&hash(proof.boot)===asmBootProof);
 check(grant.wizardFixture===prebootLevelScope107(side,step,ref,fixture,asmRequest,asmBootProof)&&stamp(asmIssued));
 const prior=decode(proof.closed),intent=decode(proof.intent),result=decode(proof.result);
 exact(prior,fields);
 check(asmRequest===hash(proof.closed)&&asmIssued===prior.issued&&prior.code===grant.code&&
  same(prior.references,grant.references)&&same(prior.binding,grant.binding));
 validateTrialGrant('workflow94',grant,grant.binding,grant.issued);
 validateTrialGrant('workflow94',prior,grant.binding,intent.at);
 validateTrialGrant('workflow94',prior,grant.binding,result.at);
 const origin=asmTarget(prior,side,'asm-provision',asmFixture(prior.moduleTrial,'asm-provision'));
 check(stamp(intent.at)&&intent.at+660000<prior.expires&&intent.at<result.at&&result.at<grant.issued&&
  grant.issued-result.at<2700000&&same(intent,{at:intent.at,value:{step:'asm-provision',side,fixture:prior.wizardFixture}}));
 const {forward,inverse}=asmCommands(side,'asm-provision');
 check(same(result,{at:result.at,value:{result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',
  prior:'apm,ltm',requested:'asm,ltm',forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),
  validatedAndDiscarded:3,provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false}}));
 checkBoot(grant,decode(proof.boot),origin,result.at);
 return ref;
}
export function priorPrebootLevel107(grant,side,step,fixture,root){
 check(arguments.length===5&&side==='2'&&step==='level-lifecycle'&&stamp(grant.asmIssued)&&digest(grant.asmRequest)&&digest(grant.asmBootProof));
 const prefix=root+'/trial-'+grant.asmRequest+'-asm-provision2-';
 const proof={boot:protectedFile(prefix+'preboot.json',16384),closed:readFileSync('/etc/insight-studio/workflow94.'+grant.asmIssued+'.closed'),
  intent:readFileSync(prefix+'intent.json'),result:readFileSync(prefix+'result.json')};
 return prebootLevelTarget107(grant,side,step,fixture,proof);
}
