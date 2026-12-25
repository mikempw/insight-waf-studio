// Auto-assigned VLAN tags change the requested network configuration.
// Never label these controls as an exact match to RC.29 HTTP traffic.
import {httpVectors,dual,dualUndo} from './rc91-http-vectors.mjs';
const withoutTags=commands=>commands.map(line=>line.replace(/ tag 329[01] interfaces add /,' interfaces add '));
export function autoVectors(){
 if(arguments.length)throw Error('Fixed controls only');
 const rows=[];
 const add=(id,commands)=>rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
 for(const row of httpVectors().slice(0,24))add('auto-'+row.id,withoutTags(row.commands));
 const automatic=withoutTags(dual);
 for(const [side,index] of [['client',0],['server',1]]){
  const single=automatic.with(index,dual[index]);
  add('explicit-'+side,single);
  add('explicit-'+side+'-combined',[...single,...dualUndo]);
 }
 return Object.freeze(rows);
}
