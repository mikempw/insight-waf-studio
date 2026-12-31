// Fixed module changes on the enrolled original profiles. Validation only.
// Each change removes unneeded modules before enabling dependencies.
import {hash} from '../lib/live-verify.mjs';
const profiles={
 protection:'apm,asm,ltm,swg',
 carrier:'cgnat,ltm,pem',
 fraud:'fps,ltm',
 edge:'apm,dos,fps,lc,ltm',
 services:'asm,avr,cgnat,ltm,pem,sslo',
 combined:'apm,asm,cgnat,fps,ltm,pem,swg',
 routing:'gtm,lc,ltm',
 security:'afm,apm,asm,dos,ltm,swg',
 access:'apm,asm,ltm',
 reporting:'asm,avr,ltm'
};
export const candidates=Object.freeze(profiles);
export const originals=Object.freeze(['asm,ltm','apm,ltm']);
const reduced=Object.freeze({
 noswg:'apm,asm,cgnat,fps,ltm,pem',
 noasm:'apm,cgnat,fps,ltm,pem,swg',
 security:'afm,apm,asm,dos,ltm',
 small:'apm,ltm,swg',
 app:'asm,cgnat,fps,ltm,pem',
 network:'apm,cgnat,fps,ltm,pem',
 policy:'apm,asm,fps,ltm'
});
export const alternatives=reduced;
// The six-module trial passed capacity validation but hit a module
// license warning on startup. Only the two detached protection forms
// are candidates on the smaller, separately surveyed access profile.
export const trialProfile=candidates.access;
export function provisioningVectors(modules){
 if(arguments.length!==1)throw Error('PROFILE_107');
 return build(modules,profiles);
}
export function reducedVectors(modules){
 if(arguments.length!==1)throw Error('PROFILE_107');
 return build(modules,reduced);
}
function build(modules,targets){
 if(!originals.includes(modules))throw Error('PROFILE_107');
 const before=modules.split(',');
 const edit=(m,on)=>'modify sys provision '+m+' level '+(on?'nominal':'none');
 return Object.entries(targets).map(([id,target])=>{
  const after=target.split(',');
  const changes=[...before.filter(m=>!after.includes(m)),...after.filter(m=>!before.includes(m))];
  return [id,changes.map(m=>edit(m,after.includes(m))),changes.toReversed().map(m=>edit(m,before.includes(m)))];
 });
}
export const reducedScope=()=>hash(JSON.stringify(['107/reduced',...originals.map(m=>reducedVectors(m))]));
export const capacityScope=()=>hash(JSON.stringify(['107/capacity',...originals.map(m=>provisioningVectors(m))]));
