// Historical, fixed application replies from test/rc49-traffic.json. This
// data does not come from the current paired validate-and-discard trial.
import {priorityEdit,priorityVectors} from './rc91-priority-vectors.mjs';
const sha=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(text))),b=>b.toString(16).padStart(2,'0')).join('');
function frozen(x){
 if(!x||typeof x!=='object'||Object.isFrozen(x))return x;
 Object.values(x).forEach(frozen);
 return Object.freeze(x);
}
const sample=letter=>{
 if(!'ABX'.includes(letter))throw Error('Unknown historical reply');
 return {member:'/Common/qa_backend_'+(letter==='A'?'a':'b')+':8443',status:letter==='X'?503:200};
};

export async function priorityReplay(scenario){
 if(arguments.length!==1||!['normal','fault'].includes(scenario))throw Error('Choose a recorded HTTP scenario');
 const {default:history}=await import('./rc91-priority-history.mjs');
 const proposal=priorityEdit();
 if(await sha(JSON.stringify(history))!=='58702b3d77ffa0f35ec748bc9f41885f4195e54eba32bd35c3e3dda625643a6f'||
    await sha(JSON.stringify(proposal))!=='ca4f3a5ff1ce8542779cff9301fec129ce40625af3df40fc4234ce9c18542932'||
    await sha(JSON.stringify(priorityVectors()[2].commands))!=='692f66cbef3afe54158de938cc21605b67455e730b225e946f35818b9116f7d9')
  throw Error('Historical HTTP comparison changed');
 const fault=scenario==='fault';
 const {samples,build,modules,outcome}=history[Number(fault)];
 const observations={};
 for(const [phase,key] of [['before','BEFORE'],['after','CHANGED'],['rollback','REVERTED']]){
  observations[phase]=samples[key].map(s=>Array.from(s,sample));
 }
 // The request source represents the original client network. The
 // capture did not preserve the exact client address or wall-clock time.
 return frozen({...proposal,request:{...proposal.request,uri:fault?'/rc49-health':'/'},
  observations,build,modules,outcome,recordedAt:null,scenario,trafficVerified:false,
  deploymentEnabled:false,rollbackVerified:false});
}
