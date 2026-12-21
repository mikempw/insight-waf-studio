// Synthetic controls only. No customer exports or device write path.
export const controls={
 ltm:'ltm pool /Common/qa_pool { }\nltm virtual /Common/qa_web { destination /Common/198.51.100.31:443 pool /Common/qa_pool }',
 irules:'ltm rule /Common/qa_rule {\n    when HTTP_REQUEST { return }\n}\nltm virtual /Common/qa_web { destination /Common/198.51.100.31:443 profiles { /Common/tcp { } /Common/http { } } rules { /Common/qa_rule } }',
 analytics:'analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }',
 urldb:'sys url-db download-schedule urldb { status false }',
};
export function historical(digest){
 return Object.entries(controls).map(([module,body])=>{
   const text=body+'\n';
   return {module,index:0,text,sha256:digest(text)};
 });
}

export const transactions={
 afm:[
  'create security firewall address-list /Common/qa_addr addresses add { 192.0.2.17 }',
  'create security firewall rule-list /Common/qa_rules rules add { qa_allow { place-after last action accept ip-protocol tcp source { address-lists add { /Common/qa_addr } } } }'
 ]
};
