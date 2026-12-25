// Recheck each prefix in its own disposable validation-only transaction.
import {editVectors} from '../public/rc91-edit-vectors.mjs';
export function transitionVectors(){
 if(arguments.length)throw Error('Fixed transitions only');
 const original=editVectors()[0].commands.slice(0,4);
 const setup=original.slice();
 const pool='ltm pool /Common/qa_origin',vip='ltm virtual /Common/qa_vip';
 setup[2]+=' queue-depth-limit 20 queue-on-connection-limit disabled queue-time-limit 300';
 const rows=[];
 const add=(id,commands,...tail)=>rows.push(Object.freeze({id,commands:Object.freeze([...commands,...tail])}));
 const patch=fields=>'modify '+pool+' '+fields;
 const enable=patch('queue-on-connection-limit enabled'),disable=patch('queue-on-connection-limit disabled');
 const change=patch('queue-depth-limit 40'),undo=patch('queue-depth-limit 20');
 const members=limit=>patch('members modify { /Common/qa_backend_a:8080 { connection-limit '+limit+' } /Common/qa_backend_b:8080 { connection-limit '+limit+' } }');
 const cap=members(20),clear=members(0);
 add('setup',setup);
 add('depth',setup,change);
 add('restore',setup,change,undo);
 add('uncapped',setup,enable);
 add('disable',setup,enable,disable);
 add('hidden',setup,change,enable,disable,undo);
 add('cap-first',setup,cap,enable);
 add('cap-last',setup,enable,cap);
 add('clear',setup,cap,enable,clear);
 add('disable-first',setup,cap,enable,disable,clear);
 add('disable-last',setup,cap,enable,clear,disable);
 // The original service has an independent limit on the first node.
 // Repeat every prefix without it so the last member limit matters.
 for(const {id,commands} of rows.slice()){
  const bare=commands.slice();
  bare[0]=bare[0].replace(' connection-limit 100','');
  add('bare-'+id,bare);
 }
 const attached=original.slice();
 // Last-hop selection is independent of the primary service pool.
 attached[3]=attached[3].replace(' pool /Common/qa_origin ',' last-hop-pool /Common/qa_origin ');
 const del='delete '+pool,remove='delete '+vip;
 add('last-hop',attached);
 add('pool-first',attached,del);
 add('listener-first',attached,remove,del);
 add('listener-last',attached,del,remove);
 return Object.freeze(rows);
}
