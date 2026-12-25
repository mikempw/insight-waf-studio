// Static lab declarations only. The start item has one fallback to Deny.
// No user, secret, directory, remote AAA request or authentication step.
export function accessExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[];
 for(const group of ['access','hook','waf']){
  const hook=group==='hook',waf=group==='waf';
  function add(key,label){
   const name='/Common/path91_';
   const id=part=>name+part;
   const ref=part=>id(key==='wrong-'+part?'absent':part);
   const parts=[];
   const push=(part,text)=>{if(key!=='missing-'+part)parts.push([part,text]);};
   if(key!=='empty'){
    push('ui','apm policy customization-group '+id('ui')+' { source modern type logout }');
    push('agent','apm policy agent ending-deny '+id('agent')+' { customization-group '+ref('ui')+' }');
    push('deny','apm policy policy-item '+id('deny')+' { agents { '+ref('agent')+' { type ending-deny } } caption Deny item-type ending }');
    push('start','apm policy policy-item '+id('start')+' { caption Start rules { { caption fallback next-item '+ref('deny')+' } } }');
    const start=ref('start');
    const end=key==='wrong-ending'?id('absent'):id('deny');
    const items=id('start')+' { }'+(key==='omit-deny'?'':' '+id('deny')+' { }');
    push('policy','apm policy access-policy '+id('policy')+' { default-ending '+end+' items { '+items+' } start-item '+start+' }');
   }else push('policy','apm policy access-policy '+id('policy')+' { type access-policy }');
   const logging=key==='no-log'?'':' log-settings { '+(key==='wrong-log'?id('absent'):'/Common/default-log-setting')+' }';
   push('access','apm profile access '+id('access')+' { access-policy '+ref('policy')+logging+' }');
   push('node','ltm node '+id('node')+' { address 192.0.2.181 }');
   push('pool','ltm pool '+id('pool')+' { members { '+id('node')+':8443 { address 192.0.2.181 } } monitor /Common/https }');
   if(hook)push('rule','ltm rule '+id('rule')+' {\n    when HTTP_REQUEST { return }\n}');
   if(waf){
    push('guard','asm policy '+id('guard')+' { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }');
    push('front','ltm policy '+id('front')+' { controls { asm } requires { http } rules { protect { ordinal 0 actions { 0 { asm enable policy '+id('guard')+' } } } } strategy /Common/first-match }');
   }
   const profiles='/Common/tcp { } '+(key==='no-http'?'':'/Common/http { } ')+
    (waf?'/Common/websecurity { } ':'')+'/Common/clientssl { context clientside } /Common/serverssl { context serverside }'+
    (key==='detached'?'':' '+id('access')+' { }');
   push('vip','ltm virtual '+id('vip')+' { destination /Common/198.51.100.181:443 ip-protocol tcp '+
    (hook?'source 192.0.2.0/24 rules { '+id('rule')+' } ':'')+
    'pool '+id('pool')+' profiles { '+profiles+' } '+(waf?'policies { '+id('front')+' } ':'')+
    'persist { /Common/cookie { default yes } } source-address-translation { type automap } }');
   const late=([part])=>key==='late-'+part;
   const text=[...parts.filter(p=>!late(p)),...parts.filter(late)].map(p=>p[1]).join('\n')+'\n';
   rows.push(Object.freeze({id:group+'-'+key,group,label,text}));
  }
  add('standard','Fallback to Deny');
  add('empty','Empty policy without a start item');
  add('detached','Profile defined but not attached');
  add('late-agent','Declare the ending agent last');
  add('late-deny','Declare the ending item last');
  add('late-policy','Declare the policy last');
  add('late-access','Declare the access profile last');
  add('wrong-ui','Unknown logout customization group');
  add('wrong-agent','Unknown ending agent');
  add('wrong-deny','Unknown fallback item');
  add('wrong-start','Unknown start item');
  add('wrong-ending','Unknown default ending');
  add('omit-deny','Ending item left out of the policy');
  add('missing-deny','Missing ending item');
  add('missing-policy','Missing access policy');
  add('missing-access','Missing access profile');
  add('wrong-log','Unknown log setting');
  add('no-log','No explicit logging');
  add('no-http','No HTTP profile');
  add('missing-pool','Missing backend pool');
  if(hook)add('missing-rule','Missing HTTP request iRule');
  if(waf){
   add('missing-guard','Missing WAF policy');
   add('missing-front','Missing LTM policy');
  }
 }
 return Object.freeze(rows);
}
