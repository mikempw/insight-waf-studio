// Fixed example declarations. User inputs never enter an appliance trial.
export function wafExamples(){
 const out=[];
 for(const family of ['combined','separate','conditional','global']){
  const combined=family==='combined',split=family==='separate';
  const add=(key,x={})=>{
   const rows=[];
   for(const [i,n] of ['main','shop'].entries()){
    const name='/Common/waf91_'+n,ip='192.0.2.'+(71+i);
    rows.push('ltm node '+name+'_node { address '+ip+' }',
     'ltm pool '+name+' { members { '+name+'_node:8080 { address '+ip+' } } monitor /Common/http }');
   }
   const guard='/Common/waf91_guard',front='/Common/waf91_front',route='/Common/waf91_routes';
   const state=x.inactive?'inactive':'active';
   const blocking=x.transparent?'disabled':'enabled';
   const policy='asm policy '+guard+' { '+state+' policy-type security blocking-mode '+blocking+' policy-builder disabled encoding utf-8 }';
   if(!x.late)rows.push(policy);
   const path='0 { http-uri path starts-with values { /shop } }';
   const host='0 { http-host host equals values { shop.example.invalid } }';
   const condition=x.host?host:path;
   const enable='asm enable policy '+guard+(x.absent?'_absent':'');
   const action=x.disable?'asm disable':enable;
   const forward='forward select pool /Common/waf91_shop'+(x.badPool?'_absent':'');
   const rule=(name,ordinal,predicate,actions)=>name+' { ordinal '+ordinal+' '+
    (predicate?'conditions { '+predicate+' } ':'')+'actions { '+
    actions.map((a,i)=>i+' { '+a+' }').join(' ')+' } }';
   const make=(name,controls,rules,flags={})=>'ltm policy '+name+' { controls { '+controls+
    ' } requires { '+(flags.tcp?'tcp':'http')+' } rules { '+rules+
    ' } strategy /Common/'+(flags.strategy??'first-match')+(flags.draft?' status draft':'')+' }';
   let actions=combined?[action,forward]:[action];
   if(x.reverse)actions.reverse();
   if(x.double)actions.push('asm disable');
   let rules=rule('protect',0,family==='global'?'':condition,actions);
   if(x.fallback)rules+=' '+rule('other',1,'',[x.fallback==='disable'?'asm disable':enable]);
   const control=combined?'asm forwarding':'asm';
   rows.push(make(front,x.control??control,rules,x));
   if(split)rows.push(make(route,'forwarding',rule('store',0,path,[forward])));
   if(x.late)rows.push(policy);
   const profiles=['/Common/tcp { }'];
   if(!x.noHttp)profiles.push('/Common/http { }');
   if(!x.noWeb)profiles.push('/Common/websecurity { }');
   if(x.tls)profiles.push('/Common/clientssl { context clientside }');
   const links=[];
   if(!x.detached)links.push(front+(x.badLink?'_absent':'')+' { }');
   if(split)links.push(route+' { }');
   if(x.swap)links.reverse();
   rows.push('ltm virtual /Common/waf91_vip { destination /Common/198.51.100.97:'+(x.tls?443:80)+
    ' ip-protocol tcp pool /Common/waf91_main profiles { '+profiles.join(' ')+' }'+
    (links.length?' policies { '+links.join(' ')+' }':'')+' }');
   out.push(Object.freeze({id:family+'-'+key,text:rows.join('\n')+'\n'}));
  };
  for(const [key,opts] of [
   ['standard',{}],['https',{tls:true}],['transparent',{transparent:true}],['inactive',{inactive:true}],
   ['missing-policy',{absent:true}],['missing-attachment',{badLink:true}],['disable',{disable:true}],
   ['no-websecurity',{noWeb:true}],['https-no-websecurity',{noWeb:true,tls:true}],
   ['no-http',{noHttp:true}],['https-no-http',{noHttp:true,tls:true}],
   ['no-filters',{noHttp:true,noWeb:true}],['no-asm-control',{control:'forwarding'}],
   ['requires-tcp',{tcp:true}],['draft',{draft:true}],['unattached',{detached:true}],
   ['late-declaration',{late:true}],['best-match',{strategy:'best-match'}],
   ['all-match',{strategy:'all-match'}],['conflicting-actions',{double:true}]
  ])add(key,opts);
  if(family!=='global'){
   add('by-host',{host:true});
   add('default-enable',{fallback:'enable'});
   add('default-disable',{fallback:'disable'});
   add('except-shop',{disable:true,fallback:'enable'});
  }
  if(combined||split){
   add('missing-pool',{badPool:true});
   add('https-missing-pool',{badPool:true,tls:true});
  }
  if(combined){
   add('forward-first',{reverse:true});
   add('no-forwarding-control',{control:'asm'});
  }
  if(split)add('reverse-attachments',{swap:true});
 }
 return Object.freeze(out);
}
