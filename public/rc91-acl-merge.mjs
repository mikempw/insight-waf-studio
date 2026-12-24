// Separate merge declarations for the same service examples. Referenced
// address lists become literal host selectors. Never translate arbitrary TMSH.
export function aclMergeExamples(){
 const rows=[];
 function add(id,...lines){rows.push(Object.freeze({id,text:lines.join('\n')+'\n'}))}
 const node='ltm node /Common/qa_backend_a { address 192.0.2.81 }';
 const pool='ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8080 { address 192.0.2.81 } } monitor /Common/http }';
 const members='addresses { 192.0.2.17 }';
 const allow='qa_allow { action accept ip-protocol tcp source { '+members+' } }';
 const literal='security firewall rule-list /Common/qa_rules { rules { '+allow+' } }';
 const policy=rules=>'security firewall policy /Common/qa_guard { rules { '+rules+' } }';
 const linked=policy('qa_filter { rule-list /Common/qa_rules }');
 const direct=policy(allow);
 const address='security firewall address-list /Common/qa_addr { '+members+' }';
 add('isolated-address',address);
 add('address-block',address.replace('192.0.2.17','192.0.2.17 { }'));
 add('isolated-rule',literal.replace(' source { '+members+' }',''));
 add('literal-rule',literal);
 add('literal-policy',direct);
 add('literal-linked',literal,linked);
 add('literal-missing',literal,linked.replace('qa_rules','qa_absent'));
 for(const mode of ['enforced','staged']){
  const vip='ltm virtual /Common/qa_vip { destination /Common/198.51.100.98:80 ip-protocol tcp pool /Common/qa_origin fw-'+mode+
   '-policy /Common/qa_guard profiles { /Common/tcp { context all } /Common/http { context all } } }';
  add('direct-'+mode,node,pool,direct,vip);
  add('absent-'+mode,node,pool,vip);
  add('literal-'+mode,node,pool,literal,linked,vip);
  add(mode+'-drop',node,pool,literal.replace('action accept','action drop'),linked,vip);
  add(mode+'-decisive',node,pool,literal.replace('action accept','action accept-decisively'),linked,vip);
 }
 return Object.freeze(rows);
}
