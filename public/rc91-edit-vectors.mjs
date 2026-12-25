// Validation-only TMSH batches. The first four creates supply all service
// state. A reverse targets that intermediate state, a cleanup targets empty.
// A wrong reverse can be syntactically valid and still leave different state.
export function editVectors(){
 if(arguments.length)throw Error('Fixed transactions only');
 const a='/Common/qa_backend_a',b='/Common/qa_backend_b';
 const origin='/Common/qa_origin',alternate='/Common/qa_alternate';
 const pool='ltm pool '+origin,virtual='ltm virtual /Common/qa_vip';
 const first=a+':8080 { priority-group 10 ratio 2 }',second=b+':8080 { priority-group 5 ratio 1 }';
 const both=first+' '+second;
 const profiles='/Common/tcp { context all } /Common/http { context all }';
 const initial=[
  'create ltm node '+a+' address 192.0.2.81 connection-limit 100',
  'create ltm node '+b+' address 192.0.2.82',
  'create '+pool+' members add { '+both+' } monitor /Common/http min-active-members 1 load-balancing-mode ratio-member',
  'create '+virtual+' destination /Common/198.51.100.101:80 ip-protocol tcp pool '+origin+
   ' profiles add { '+profiles+' } source-address-translation { type automap }'
 ];
 const cleanup=['delete '+virtual,'delete '+pool,'delete ltm node '+b,'delete ltm node '+a];
 const rows=[];
 function add(id,...edits){
  const commands=Object.freeze([...initial,...edits]);
  rows.push(Object.freeze({id,commands}));
 }
 function compare(name,forward,reverse,wrong){
  add(name+'-forward',forward);
  add(name+'-reverse',forward,reverse);
  add(name+'-wrong',forward,wrong);
 }
 const change='modify '+pool+' ',vip='modify '+virtual+' ';
 const members=(op,items)=>change+'members '+op+' { '+items+' }';
 const patch=s=>members('modify',b+':8080 { '+s+' }');
 const priority=n=>patch('priority-group '+n);
 const ratio=n=>patch('ratio '+n);
 const limit=n=>'modify ltm node '+a+' connection-limit '+n;
 const monitor=m=>change+'monitor /Common/'+m;
 add('service-forward');
 add('service-cleanup',...cleanup);
 compare('priority',priority(15),priority(5),priority(10));
 add('priority-cleanup',priority(15),priority(5),...cleanup);
 add('priority-missing-member',members('modify',b+':8081 { priority-group 15 }'));
 compare('ratio',ratio(3),ratio(1),ratio(2));
 add('ratio-zero',ratio(0));
 compare('monitor',monitor('tcp'),monitor('http'),monitor('https'));
 add('monitor-missing',monitor('qa_absent'));
 compare('limit',limit(200),limit(100),limit(150));
 const extra=b+':8081 { priority-group 5 ratio 1 }';
 compare('add',members('add',extra),members('delete',b+':8081'),members('delete',b+':8080'));
 add('add-duplicate',members('add',second));
 compare('remove',members('delete',b+':8080'),members('add',second),members('add',extra));
 const replace=items=>members('replace-all-with',items);
 compare('replace',replace(first+' '+extra),replace(both),replace(first));

 const setProfiles=s=>'profiles replace-all-with { '+s+' }';
 const udp=setProfiles('/Common/udp { context all }');
 const restore=vip+'ip-protocol tcp '+setProfiles(profiles);
 compare('protocol',vip+'ip-protocol udp '+udp,restore,vip+'ip-protocol tcp');
 add('protocol-only',vip+'ip-protocol udp');
 add('profile-only',vip+udp);
 compare('profile',vip+setProfiles('/Common/tcp { context all }'),vip+setProfiles(profiles),
  vip+setProfiles('/Common/tcp { context all } /Common/http { context serverside }'));
 const translate=mode=>vip+'source-address-translation { type '+mode+' }';
 compare('snat',translate('none'),translate('automap'),translate('snat'));
 add('snat-missing',translate('snat pool /Common/qa_absent'));

 const create='create ltm pool '+alternate+' members add { '+b+':8080 } monitor /Common/http';
 const use=vip+'pool '+alternate,drop='delete ltm pool '+alternate;
 add('switch-forward',create,use);
 add('switch-reverse',create,use,vip+'pool '+origin,drop);
 add('switch-wrong',create,use,drop);
 add('switch-missing',vip+'pool /Common/qa_absent');
 return Object.freeze(rows);
}
