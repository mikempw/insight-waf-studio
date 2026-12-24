// Fixed documentation addresses for a three-member HTTP service. No device data.
export function priorityExamples(){
 const cases=[];
 const add=(id,{min=1,groups=[10,10,5],a='',b='',c='',node='',option='',monitor='/Common/http',method=''}={})=>{
  const rows=[],members=[];
  for(const [i,side] of ['a','b','c'].entries()){
   const name='/Common/tier91_'+side,ip='192.0.2.'+(51+i);
   rows.push('ltm node '+name+' { address '+ip+(i===0&&node?' '+node:'')+' }');
   const extra=[a,b,c][i];
   members.push(name+':8080 { address '+ip+(groups[i]==null?'':' priority-group '+groups[i])+(extra?' '+extra:'')+' }');
  }
  const fields=['members { '+members.join(' ')+' }'];
  if(min!=null)fields.push('min-active-members '+min);
  if(method)fields.push('load-balancing-mode '+method);
  if(monitor)fields.push('monitor '+monitor);
  if(option)fields.push(option);
  rows.push('ltm pool /Common/tier91_pool { '+fields.join(' ')+' }',
   'ltm virtual /Common/tier91_vip { destination /Common/198.51.100.95:80 ip-protocol tcp pool /Common/tier91_pool profiles { /Common/tcp { } /Common/http { } } }');
  cases.push(Object.freeze({id,text:rows.join('\n')+'\n'}));
 };
 const nums=[0,1,2,3,4,255,256,65535,65536,2147483647,2147483648,4294967295,4294967296,-1];
 for(const n of nums)add('minimum-'+n,{min:n});
 for(const n of nums)add('priority-'+n,{groups:[n,10,5]});
 for(const field of ['ratio','connection-limit'])for(const n of nums)add(field+'-'+n,{a:field+' '+n});
 for(const [id,groups] of [['descending',[15,10,5]],['default',[null,null,null]],['zero',[0,0,0]],['mixed',[10,null,0]]]){
  for(const min of [null,0,1,2,3])add(id+'-'+(min??'omitted'),{groups,min});
 }
 for(const session of ['', 'user-enabled','user-disabled','monitor-enabled','monitor-disabled','invalid']){
  for(const state of ['', 'user-up','user-down','up','down','invalid']){
   const a=[session&&'session '+session,state&&'state '+state].filter(Boolean).join(' ');
   if(a)add('member-'+(session||'default')+'-'+(state||'default'),{a});
  }
 }
 const disabled='session user-disabled',down='state user-down';
 for(const [label,a] of [['disabled',disabled],['down',down],['forced',disabled+' '+down]]){
  add('parent-'+label,{node:a});
  add('top-'+label,{a,b:a});
  add('all-'+label,{a,b:a,c:a});
  add('partial-'+label,{min:2,a});
  add('override-'+label,{node:a,a:'session user-enabled state user-up'});
 }
 for(const method of ['round-robin','ratio-member','ratio-node','least-connections-member','least-connections-node',
   'fastest-app-response','fastest-node','observed-member','observed-node','predictive-member','predictive-node',
   'dynamic-ratio-member','dynamic-ratio-node','weighted-least-connections-member','weighted-least-connections-node',
   'ratio-least-connections-member','ratio-least-connections-node','invalid']){
  add('method-'+method,{method});
 }
 for(const [id,monitor] of [['omitted',''],['none','none'],['tcp','/Common/tcp'],['both','/Common/http and /Common/tcp'],
  ['one','min 1 of { /Common/http /Common/tcp }'],['two','min 2 of { /Common/http /Common/tcp }'],
  ['three','min 3 of { /Common/http /Common/tcp }'],['zero','min 0 of { /Common/http /Common/tcp }'],
  ['missing','/Common/tier91_missing'],['duplicate','/Common/http and /Common/http']])add('monitor-'+id,{monitor});
 for(const action of ['none','drop','reset','reselect','invalid'])add('down-'+action,{option:'service-down-action '+action});
 return Object.freeze(cases);
}
