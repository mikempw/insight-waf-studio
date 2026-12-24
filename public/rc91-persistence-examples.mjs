// Fixed two-member services for paired validation. Never contains client cookies.
export function persistenceExamples(){
 const rows=[];
 const prefix='/Common/stick91_';
 const cookie='/Common/cookie',source='/Common/source_addr',absent=prefix+'missing';
 for(const group of ['http','tcp','https','waf','access','combined']){
  const tls=!['tcp','http'].includes(group);
  const waf=['waf','combined'].includes(group),access=['access','combined'].includes(group);
  const lines=[
   'ltm node '+prefix+'a { address 192.0.2.81 }',
   'ltm node '+prefix+'b { address 192.0.2.82 }',
   'ltm pool '+prefix+'pool { members { '+prefix+'a:8080 { address 192.0.2.81 } '+prefix+'b:8080 { address 192.0.2.82 } } monitor /Common/http load-balancing-mode round-robin }'
  ];
  const profiles=['/Common/tcp { }'];
  if(group!=='tcp')profiles.push('/Common/http { }');
  if(tls)profiles.push('/Common/clientssl { context clientside }');
  if(waf){
   lines.push('asm policy '+prefix+'guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }',
    'ltm policy '+prefix+'enforce { controls { asm } requires { http } rules { inspect { ordinal 0 actions { 0 { asm enable policy '+prefix+'guard } } } } strategy /Common/first-match }');
   profiles.push('/Common/websecurity { }');
  }
  if(access){
   lines.push('apm policy access-policy '+prefix+'ap { type access-policy }',
    'apm profile access '+prefix+'access { access-policy '+prefix+'ap log-settings { /Common/default-log-setting } }');
   profiles.push(prefix+'access { }');
  }
  const attachment=(name,flag='yes')=>name+' { '+(flag?'default '+flag+' ':'')+'}';
  const c=attachment(cookie),s=attachment(source);
  function add(key,label,primary='',fallback=''){
   const fields=['destination /Common/198.51.100.99:'+(tls?443:80),'ip-protocol tcp','pool '+prefix+'pool',
    'profiles { '+profiles.join(' ')+' }'];
   if(primary)fields.push('persist { '+primary+' }');
   if(fallback)fields.push('fallback-persistence '+fallback);
   if(waf)fields.push('policies { '+prefix+'enforce { } }');
   fields.push('source-address-translation { type automap }');
   const virtual='ltm virtual '+prefix+'service { '+fields.join(' ')+' }';
   rows.push(Object.freeze({id:group+'-'+key,text:[...lines,virtual].join('\n')+'\n',group,label}));
  }
  add('cookie','Cookie as default',c);
  add('source','Source address as default',s);
  add('plain','No persistence');
  add('fallback','Cookie with source address fallback',c,source);
  add('reverse','Source address with cookie fallback',s,cookie);
  add('same-cookie','Cookie also used as fallback',c,cookie);
  add('same-source','Source address also used as fallback',s,source);
  add('only-source','Source address fallback alone','',source);
  add('only-cookie','Cookie fallback alone','',cookie);
  add('missing','Missing default profile',attachment(absent));
  add('missing-fallback','Missing fallback profile',c,absent);
  add('two','Both profiles marked default',c+' '+s);
  add('implicit','Neither profile marked default',attachment(cookie,'')+' '+attachment(source,''));
  add('first','Cookie default with secondary source address',c+' '+attachment(source,'no'));
  add('second','Source address default with secondary cookie',attachment(cookie,'no')+' '+s);
  add('duplicate','Cookie profile repeated',c+' '+c);
  add('unset','Cookie default explicitly disabled',attachment(cookie,'no'));
  add('implicit-cookie','Cookie without a default setting',attachment(cookie,''));
 }
 return Object.freeze(rows);
}
