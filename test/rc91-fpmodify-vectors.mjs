import {fpcontextVectors} from './rc91-fpcontext-vectors.mjs';

// Only the net submitted graph receives a VE verdict. The standalone
// replacement prefix and the replacement plus cleanup are separate trials.
export function fpmodifyVectors(){
 if(arguments.length)throw Error('Fixed HTTP bridge edits only');
 const rows=[],catalog=fpcontextVectors();
 const create=shape=>catalog.find(c=>c.id==='bridge-'+shape).commands;
 const replace=shape=>{
  const [,profiles]=/ profiles add (\{ .* \}) source-address-translation /.exec(create(shape).at(-1));
  return 'modify ltm virtual /Common/qa_ctl_vip profiles replace-all-with '+profiles;
 };
 const pool='modify ltm virtual /Common/qa_ctl_vip pool /Common/qa_ctl_pool';
 const cleanup=['virtual /Common/qa_ctl_vip','pool /Common/qa_ctl_pool','node /Common/qa_ctl_node'].map(k=>'delete ltm '+k);
 const add=(id,commands)=>rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
 const good=create('all-all'),restore=replace('all-all');
 add('start',[...good]);
 add('same',[...good,restore]);
 add('pool',[...good,pool]);
 for(const [label,shape] of [['empty','empty-empty'],['explicit','bare-all'],['braced','bare-empty']]){
  const edit=replace(shape);
  add(label+'-replace',[...good,edit]);
  add(label+'-restore',[...good,edit,restore]);
 }
 for(const tcp of ['all','empty','bare']){
  const shape=tcp+'-bare',bad=create(shape),edit=replace(shape);
  add(tcp+'-bad',[...good,edit]);
  add(tcp+'-bad-pool',[...good,edit,pool]);
  add(tcp+'-reset',[...good,edit,restore]);
  add(tcp+'-repair',[...bad,restore]);
  add(tcp+'-teardown',[...good,edit,...cleanup]);
 }
 add('preserve-bare',[...create('all-bare'),pool]);
 // Include the exact one-field repair of each bad edit, including
 // combinations where a later pool update leaves HTTP untouched.
 add('empty-corrected',[...good,replace('empty-all')]);
 for(const tcp of ['all','empty','bare'])
  add(tcp+'-corrected-pool',[...good,replace(tcp+'-all'),pool]);
 return Object.freeze(rows);
}
