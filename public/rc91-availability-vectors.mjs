// Fixed validation-only transactions. The configured values in each
// synthetic baseline are explicit, never inferred from a runtime status.
import {priorityVectors,priorityBaseline} from './rc91-priority-vectors.mjs';

const enabled='session user-enabled state user-up';
const disabled='session user-disabled',down='state user-down';
const offline=disabled+' '+down;
const node=(key,value)=>'modify ltm node /Common/qa_backend_'+key+' '+value;
const member=(key,value)=>'modify ltm pool /Common/qa_origin members modify { /Common/qa_backend_'+key+':8443 { '+value+' } }';

export function availabilityVectors(){
 if(arguments.length)throw Error('Fixed availability checks only');
 const list=[],primary=priorityVectors();
 for(const family of ['four','six']){
  const setup=primary.find(row=>row.id===family+'-http-setup').commands.map((s,i)=>
   i===4||i===5?s+' '+enabled:i===6?s.replace(/priority-group (10|5) /g,'priority-group $1 '+enabled+' '):s);
  const add=(name,...edits)=>list.push(Object.freeze({id:family+'-'+name,commands:Object.freeze([...setup,...edits])}));
  add('setup');
  for(const [kind,cmd] of [['member',member],['node',node]]){
   const set=(name,...edits)=>add(kind+'-'+name,...edits.map(value=>cmd('a',value)));
   set('disable',disabled);
   set('down',down);
   set('offline',offline);
   set('inverse',offline,enabled);
   set('wrong',offline,'session user-enabled');
   set('monitor','session monitor-enabled');
   set('runtime','state up');
   set('invalid-session','session disabled');
   set('invalid-state','state disabled');
  }
  add('wrong-port',member('a',disabled).replace(':8443 ',':8444 '));
  add('missing-node',node('missing',disabled));
  add('both-disabled',member('a',disabled),member('b',disabled));
  add('both-down',node('a',down),node('b',down));
  add('mixed',node('a',offline),member('b',offline));
  add('parent',node('a',offline),member('a',enabled));
  add('child',member('a',offline),node('a',enabled));
 }
 return Object.freeze(list);
}
export function availabilityEdit(id){
 const row=availabilityVectors().find(r=>r.id===id);
 if(!row||row.commands.length<9)throw Error('Choose a fixed service edit');
 const family=id.split('-')[0];
 const proposal=row.commands.slice(8);
 const hasUndo=/-(wrong|inverse)$/.test(id);
 const rollback=hasUndo?proposal.pop()+'\n':null;
 const v6=family==='six';
 return Object.freeze({base:priorityBaseline(row.commands),change:proposal.join('\n'),rollback,
  request:Object.freeze({source:v6?'2001:db8:77::4':'198.18.77.4',destination:v6?'2001:db8:77::3':'198.18.77.3',
   port:80,protocol:'tcp',vlan:'/Common/qa_client',uri:'/'})});
}
