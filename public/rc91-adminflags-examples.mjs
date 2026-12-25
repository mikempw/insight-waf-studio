// Whole declarations for verify-merge, isolated from TMSH edit evidence.
export function adminFlagsExamples(){
 const rows=[];
 for(const six of [false,true]){
  const ip=n=>six?'2001:db8:78::'+n:'198.18.78.'+n;
  const path='/Common/edge91_';
  const add=(key,parent,member,other='')=>{
   const text=[
    'ltm node '+path+'a { address '+ip(4)+parent+' }',
    'ltm node '+path+'b { address '+ip(5)+' }',
    'ltm pool '+path+'origin { min-active-members 1 monitor /Common/http members { '+path+'a:8443 { priority-group 10'+member+' } '+path+'b:8443 { priority-group 5'+other+' } } }',
    'ltm virtual '+path+'vip { destination /Common/'+(six?'2001:db8:77::3.80':'198.18.77.3:80')+' ip-protocol tcp pool '+path+'origin profiles { /Common/http { } /Common/tcp { } } }'
   ].join('\n')+'\n';
   rows.push(Object.freeze({id:(six?'six-':'four-')+key,text}));
  };
  const online=' session user-enabled state user-up',offline=' session user-disabled state user-down';
  add('base','','');
  add('both',online,online);
  add('parent',offline,online);
  add('child',online,offline);
  add('all-down',offline,'',offline);
  add('mixed',' session user-disabled',' state user-up',' state user-down');
  for(const [key,value] of Object.entries({
   enabled:online,disabled:' session user-disabled',down:' state user-down',offline,
   monitored:' session monitor-enabled',excluded:' session monitor-disabled',
   up:' state up',unhealthy:' state down','invalid-session':' session disabled','invalid-state':' state disabled'
  })){
   add('node-'+key,value,'');
   add('member-'+key,'',value);
  }
 }
 return Object.freeze(rows);
}
