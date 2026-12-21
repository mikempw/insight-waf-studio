import {catalog} from '../public/change-wizard.mjs';

// A disabled feature can hide only part of a TMSH path. Match the exact
// rejected token and check both configured level and runtime allocation.
const hidden={
 asm:['asm'],apm:['apm'],gtm:['gtm'],afm:['policy'],pem:['pem'],cgnat:['lsn-pool'],
 avr:['analytics'],ilx:['ilx'],lc:['gtm','gtm'],swg:['apm','apm'],fps:['anti-fraud'],
 security:['log','asm','afm','dos','fps'],dos:['dos','asm','afm'],vcmp:['vcmp']
};
export function moduleReport(stdout){
 const lines=stdout.trimEnd().split('\n');
 const invalid=()=>{throw Error('Incomplete or ambiguous appliance module observations.')};
 if(lines.pop()!=='UNCHANGED')invalid();
 const values={platform:new Map(),level:new Map(),read:new Map(),allocation:new Map(),hint:new Map()};
 for(const line of lines){
   if(!/^(platform vcmp VE_NO_ALLOCATION|level [a-z0-9-]+ (nominal|none|dedicated|minimum)|hint [a-z0-9-]+|allocation [a-z0-9-]+ (present|zero)|read [a-z0-9-]+ (EMPTY|OBJECTS|SYNTAX|UNEXPECTED|WARNING|UNAVAILABLE|ERROR|TOKEN_[a-z-]+))$/.test(line))invalid();
   const [kind,key,value]=line.split(' ');
   if(values[kind].has(key))invalid();
   values[kind].set(key,value);
 }
 const expected=new Set([...catalog.map(([id])=>id),'dos']);
 if(values.read.size!==expected.size||!values.level.has('ltm'))invalid();
 for(const key of expected)if(!values.read.has(key))invalid();
 for(const key of values.level.keys())if(!values.allocation.has(key))invalid();
 const unavailable=[...values.level].filter(([,level])=>level==='none').map(([key])=>key);
 const blocked=[],unresolved=[];
 const disabled=k=>values.level.get(k)==='none'&&values.allocation.get(k)==='zero';
 for(const [key,status] of values.read){
   if(['OBJECTS','EMPTY'].includes(status))continue;
   const [token,...also]=hidden[key]??[];
   if(token&&status==='TOKEN_'+token){
     if(key==='vcmp'){
       if(values.platform.has(key)&&!values.level.has(key)&&!values.allocation.has(key)){
         blocked.push({key,reason:'VE_NO_ALLOCATION'});continue;
       }
     }else{
       const dependencies=key==='security'?also:[key,...also];
       if(dependencies.every(disabled)){
         blocked.push({key,reason:'INACTIVE_NAMESPACE',dependencies});continue;
       }
     }
   }
   unresolved.push(key);
 }
 return {result:'INSPECTED',unchanged:true,proposalVerified:false,unavailable,blocked,unresolved,lines};
}
