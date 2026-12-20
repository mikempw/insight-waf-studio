import {catalog} from '../public/change-wizard.mjs';

export function moduleReport(stdout){
 const lines=stdout.trimEnd().split('\n');
 const invalid=()=>{throw Error('Incomplete or ambiguous appliance module observations.')};
 if(lines.pop()!=='UNCHANGED')invalid();
 const values={level:new Map(),read:new Map(),allocation:new Map(),hint:new Map()};
 for(const line of lines){
   if(!/^(level [a-z0-9-]+ (nominal|none|dedicated|minimum)|hint [a-z0-9-]+|allocation [a-z0-9-]+ (present|zero)|read [a-z0-9-]+ (EMPTY|OBJECTS|SYNTAX|UNEXPECTED|WARNING|UNAVAILABLE|ERROR))$/.test(line))invalid();
   const [kind,key,value]=line.split(' ');
   if(values[kind].has(key))invalid();
   values[kind].set(key,value);
 }
 const expected=new Set([...catalog.map(([id])=>id),'dos']);
 if(values.read.size!==expected.size||!values.level.has('ltm'))invalid();
 for(const key of expected)if(!values.read.has(key))invalid();
 for(const key of values.level.keys())if(!values.allocation.has(key))invalid();
 const unavailable=[...values.level].filter(([,level])=>level==='none').map(([key])=>key);
 const unresolved=[...values.read].filter(([,status])=>!['OBJECTS','EMPTY'].includes(status)).map(([key])=>key);
 return {result:'INSPECTED',unchanged:true,proposalVerified:false,unavailable,unresolved,lines};
}
