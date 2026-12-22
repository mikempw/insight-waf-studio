// Compare attended counters only. This cannot establish their provenance,
// verify configuration rollback, or authorize a deployment.
const phases=['before','staged','enforced','after'];

export function checkEnforcement(samples){
 if(!Array.isArray(samples)||samples.length!==phases.length||
    Reflect.ownKeys(samples).length!==phases.length+1)throw Error('Require exactly four enforcement samples');
 for(const [index,phase] of phases.entries()){
   const row=Object.getOwnPropertyDescriptor(samples,index)?.value;
   const restricted=phase==='enforced'?0:3;
   const expected={phase,dns:8,allowed:3,restricted,blocked:1,originGet:3+restricted,originBad:0};
   if(!row||typeof row!=='object'||Object.getPrototypeOf(row)!==Object.prototype||
      Reflect.ownKeys(row).length!==Object.keys(expected).length)throw Error('Invalid enforcement sample for '+phase);
   for(const [key,value] of Object.entries(expected)){
     const field=Object.getOwnPropertyDescriptor(row,key);
     if(!field?.enumerable||!Object.is(field.value,value))throw Error('Unexpected '+key+' for '+phase);
   }
 }
 return {sample:'MATCHING_ENFORCEMENT',proposalVerified:false,deploymentEnabled:false};
}
