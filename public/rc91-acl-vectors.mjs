// Fixed synthetic transactions. A delete always refers to an object created
// earlier in the same batch. The connected trial is validation-only.
export function aclVectors(){
 if(arguments.length)throw Error('Fixed transactions only');
 const rows=[];
 const add=(id,commands)=>rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
 const clients='security firewall address-list /Common/qa_addr';
 const rules='security firewall rule-list /Common/qa_rules';
 const policy='security firewall policy /Common/qa_guard';
 const node='ltm node /Common/qa_backend_a';
 const pool='ltm pool /Common/qa_origin';
 const vip='ltm virtual /Common/qa_vip';
 const addr='create '+clients+' addresses add { 192.0.2.17 }';
 const source='source { address-lists add { /Common/qa_addr } }';
 const grant='qa_allow { place-after last action accept ip-protocol tcp '+source+' }';
 const list='create '+rules+' rules add { '+grant+' }';
 const bind='create '+policy+' rules add { qa_filter { place-after last rule-list /Common/qa_rules } }';
 const stack=[addr,list,bind];
 const remove=names=>names.map(o=>'delete '+o);
 add('list-forward',[addr,list]);
 add('list-canonical',[addr,list,...remove([rules,clients])]);
 add('list-premature',[addr,list,...remove([clients,rules])]);
 add('list-missing',[addr,list.replace('qa_addr','qa_absent')]);
 add('list-late',[list,addr]);
 add('policy-forward',stack);
 add('policy-missing',[addr,list,bind.replace('qa_rules','qa_absent')]);
 add('policy-canonical',[...stack,...remove([policy,rules,clients])]);
 for(const stage of ['enforced','staged']){
  const listener='create '+vip+' destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/qa_origin '+
   'profiles add { /Common/tcp { context all } /Common/http { context all } } fw-'+stage+'-policy /Common/qa_guard';
  const service=['create '+node+' address 192.0.2.81',
   'create '+pool+' members add { /Common/qa_backend_a:8080 } monitor /Common/http',listener];
  const forward=[...stack,...service];
  const variant=(label,commands)=>add(stage+'-'+label,commands);
  variant('forward',forward);
  variant('missing-policy',[...forward.slice(0,-1),listener.replace('qa_guard','qa_absent')]);
  variant('missing-list',[addr,list,bind.replace('qa_rules','qa_absent'),...service]);
  variant('missing-address',[addr,list.replace('qa_addr','qa_absent'),bind,...service]);
  variant('drop',[addr,list.replace('action accept','action drop'),bind,...service]);
  variant('decisive',[addr,list.replace('action accept','action accept-decisively'),bind,...service]);
  const ordered=[vip,pool,node,policy,rules,clients];
  variant('canonical',[...forward,...remove(ordered)]);
  variant('residual',[...forward,...remove(ordered.slice(0,-1))]);
  variant('premature',[...forward,...remove([clients,rules,policy,vip,pool,node])]);
  variant('policy-first',[...forward,...remove([policy,vip,pool,node,rules,clients])]);
 }
 return Object.freeze(rows);
}

// Scope isolation. Compare the same source as a literal instead of
// assuming a shared address list is available in every TMSH namespace.
export function aclControlVectors(){
 if(arguments.length)throw Error('Fixed transactions only');
 const rows=aclVectors();
 const get=id=>rows.find(r=>r.id===id).commands;
 const stack=get('enforced-forward');
 const literal=stack[1].replace('address-lists add { /Common/qa_addr }','addresses add { 192.0.2.17 }');
 const bare=literal.replace(' source { addresses add { 192.0.2.17 } }','');
 const direct=literal.replace('rule-list /Common/qa_rules','policy /Common/qa_guard');
 const items=[];
 const add=(id,commands)=>items.push(Object.freeze({id,commands:Object.freeze(commands)}));
 add('isolated-address',[stack[0]]);
 add('isolated-rule',[bare]);
 add('literal-rule',[literal]);
 add('literal-policy',[direct]);
 add('literal-linked',[literal,stack[2]]);
 add('literal-missing',[literal,stack[2].replace('qa_rules','qa_absent')]);
 for(const kind of ['enforced','staged']){
  const ltm=get(kind+'-forward').slice(3);
  add('literal-'+kind,[literal,stack[2],...ltm]);
  add('direct-'+kind,[direct,...ltm]);
  add('absent-'+kind,ltm);
 }
 return Object.freeze(items);
}
