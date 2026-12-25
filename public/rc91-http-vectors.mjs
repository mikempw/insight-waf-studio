// Fixed HTTP laboratory configuration on reserved benchmark networks.
// The original RC.29 arrays remain independently pinned in the test suite.
// Never install the example on connected appliances.
export const dual=Object.freeze([
 'create net vlan /Common/qa_client tag 3290 interfaces add { 1.1 { untagged } }',
 'create net vlan /Common/qa_server tag 3291 interfaces add { 1.2 { untagged } }',
 'create net self /Common/qa_front address 198.18.77.1/29 vlan /Common/qa_client allow-service none',
 'create net self /Common/qa_back address 198.18.78.1/29 vlan /Common/qa_server allow-service none',
 'create ltm node /Common/qa_backend_a address 198.18.78.4',
 'create ltm node /Common/qa_backend_b address 198.18.78.5',
 'create ltm pool /Common/qa_origin members add { /Common/qa_backend_a:8443 /Common/qa_backend_b:8443 } monitor /Common/http',
 'create ltm virtual /Common/qa_vip destination /Common/198.18.77.3:80 source 198.18.77.0/29 ip-protocol tcp pool /Common/qa_origin profiles add { /Common/tcp { context all } /Common/http { context all } } source-address-translation { type automap } vlans add { /Common/qa_client } vlans-enabled'
]);
export const dualUndo=Object.freeze([
 'delete ltm virtual /Common/qa_vip',
 'delete ltm pool /Common/qa_origin',
 'delete ltm node /Common/qa_backend_a',
 'delete ltm node /Common/qa_backend_b',
 'delete net self /Common/qa_back',
 'delete net self /Common/qa_front',
 'delete net vlan /Common/qa_client',
 'delete net vlan /Common/qa_server'
]);

const labels=['virtual','pool','node-a','node-b','back','front','client','server'];
const numbers=['one','two','three','four','five','six','seven'];
export function httpVectors(){
 if(arguments.length)throw Error('Fixed service only');
 const rows=[];
 const add=(id,commands)=>rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
 add('forward',dual);
 add('combined',[...dual,...dualUndo]);
 for(const [i,key] of numbers.entries()){
  const prefix=dual.slice(0,i+1);
  const undo=dualUndo.filter(line=>prefix.some(command=>command.startsWith('create '+line.slice(7)+' ')));
  add('prefix-'+key,prefix);
  add('undo-'+key,[...prefix,...undo]);
 }
 for(const [i,key] of labels.entries()){
  add('omit-'+key,[...dual,...dualUndo.filter((_,j)=>j!==i)]);
 }
 const changed=(id,index,from,to)=>add(id,dual.map((c,i)=>i===index?c.replace(from,to):c));
 changed('single-a',6,' /Common/qa_backend_b:8443','');
 changed('single-b',6,'/Common/qa_backend_a:8443 ','');
 changed('absent-monitor',6,'/Common/http','/Common/qa_absent');
 changed('absent-pool',7,'/Common/qa_origin','/Common/qa_absent');
 changed('absent-listener-vlan',7,'/Common/qa_client','/Common/qa_absent');
 changed('absent-self-vlan',3,'/Common/qa_server','/Common/qa_absent');
 changed('server-only',7,'/Common/qa_client','/Common/qa_server');
 changed('exclude-client',7,'vlans-enabled','vlans-disabled');
 changed('other-source',7,'198.18.77.0/29','198.18.79.0/29');
 changed('other-port',7,':80 ',':8080 ');
 changed('protocol-mismatch',7,'ip-protocol tcp','ip-protocol udp');
 changed('other-listener',7,'198.18.77.3:','198.18.77.6:');
 changed('duplicate-self',3,'198.18.78.1/29','198.18.77.1/29');
 changed('duplicate-address',5,'198.18.78.5','198.18.78.4');
 changed('disable-a',6,'qa_backend_a:8443','qa_backend_a:8443 { session user-disabled }');
 changed('disable-b',6,'qa_backend_b:8443','qa_backend_b:8443 { session user-disabled }');
 return Object.freeze(rows);
}
