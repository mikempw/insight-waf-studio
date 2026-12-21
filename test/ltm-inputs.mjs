// Each case is one independent merge proposal. Chrome checks each digest with Web Crypto.
export function buildInputs(sha){
const nodes=['a','b'].map((name,i)=>'ltm node /Common/qa_'+name+' { address 192.0.2.'+(81+i)+' }');
const members=nodes.map((_,i)=>'/Common/qa_'+['a','b'][i]+':8443 { address 192.0.2.'+(81+i)+' }').join(' ');
const profiles='/Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside }';
const cookie='persist { /Common/cookie { default yes } }';
const snat='source-address-translation { type automap }';
const rule='ltm rule /Common/qa_rule {\n    when HTTP_REQUEST { return }\n}';
const waf='asm policy /Common/qa_waf { active }';
const binding='ltm policy /Common/qa_bind { controls { asm } requires { http } rules { all { actions { 0 { asm enable policy /Common/qa_waf } } } } strategy /Common/first-match }';
const attach='policies { /Common/qa_bind { } }';
const pool='ltm pool /Common/qa_pool { members { '+members+' } monitor /Common/https load-balancing-mode round-robin }';
const vs='ltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { '+profiles+' } '+cookie+' '+snat+' }';
const service=[...nodes,pool,vs].join('\n');
const add=(base,extra)=>base.slice(0,-1)+extra+' }';
const secured=[waf,binding,rule,add(service,attach+' rules { /Common/qa_rule }')].join('\n');
const rows=[];
function sample(name,body){
 const text=body+'\n';
 const sha256=sha(text);
 if(text.includes("'")||rows.some(r=>r.module===name||r.sha256===sha256))throw Error('Invalid case '+name);
 rows.push({module:name,index:0,text,sha256});
}
sample('service/https',service);
sample('service/irule',rule+'\n'+add(service,'rules { /Common/qa_rule }'));
sample('waf/attached',secured);
sample('waf/no-rule',waf+'\n'+binding+'\n'+add(service,attach));
sample('waf/missing-policy',secured.replace(waf+'\n',''));
sample('waf/inactive',secured.replace('{ active }','{ inactive }'));
sample('waf/missing-binding',add(service,attach));
sample('waf/no-http',secured.replace('/Common/http { } ',''));
sample('waf/no-controls',secured.replace('controls { asm } ',''));
sample('waf/no-actions',secured.replace('actions { 0 { asm enable policy /Common/qa_waf } }',''));
sample('waf/logging',add(secured,'security-log-profiles { "/Common/Log illegal requests" }'));
sample('waf/missing-log',add(secured,'security-log-profiles { /Common/qa_missing }'));
sample('service/reversed',service.split('\n').reverse().join('\n'));
sample('service/missing-node',service.replace(nodes[1]+'\n',''));
sample('service/missing-pool',service.replace(pool+'\n',''));
sample('service/duplicate-vip',service+'\n'+vs.replace('qa_service','qa_other'));
sample('service/duplicate-node',service.replace('192.0.2.82','192.0.2.81'));
sample('service/missing-rule',add(service,'rules { /Common/qa_missing }'));
sample('service/mismatched-member',service.replace('8443 { address 192.0.2.81','8443 { address 192.0.2.83'));
for(const method of ['ratio-member','ratio-node','least-connections-member','least-connections-node','observed-member','observed-node','predictive-member','predictive-node','dynamic-ratio-member','dynamic-ratio-node','fastest-node','fastest-app-response','least-sessions','ratio-least-connections-member','ratio-least-connections-node','weighted-least-connections-member','weighted-least-connections-node','invalid-method']){
 sample('balance/'+method,service.replace('round-robin',method));
}
for(const m of ['tcp','http','gateway_icmp','tcp_half_open','qa_missing','https and /Common/tcp']){
 sample('monitor/'+m.split(' ')[0]+(m.includes(' ')?'-and-tcp':''),service.replace('monitor /Common/https','monitor /Common/'+m));
}
for(const [interval,timeout] of [[5,16],[5,5],[5,4],[0,16],[5,0],[10,31]]){
 sample('monitor/https-'+interval+'-'+timeout,'ltm monitor https /Common/qa_health { defaults-from /Common/https interval '+interval+' timeout '+timeout+' }\n'+service.replace('monitor /Common/https','monitor /Common/qa_health'));
}
for(const p of ['source_addr','dest_addr','ssl','hash','universal','qa_missing','none']){
 sample('persist/'+p,service.replace(cookie,p==='none'?'':cookie.replace('cookie',p)));
}
for(const p of ['source_addr','cookie','qa_missing'])sample('fallback/'+p,add(service,'fallback-persistence /Common/'+p));
for(const [key,value] of Object.entries({
 plain:'/Common/tcp { } /Common/http { }',tcp:'/Common/tcp { }',udp:'/Common/udp { }',
 noClient:profiles.replace('/Common/clientssl { context clientside } ',''),
 noServer:profiles.replace('/Common/serverssl { context serverside }',''),
 wrongSide:profiles.replace('clientside','serverside'),missing:profiles.replace('clientssl','qa_missing'),
 http2:profiles+' /Common/http2 { context clientside }',fast:profiles+' /Common/fastL4 { }',
 analytics:profiles+' /Common/analytics { }',compression:profiles+' /Common/httpcompression { }',
 websecurity:profiles+' /Common/websecurity { }',oneconnect:profiles+' /Common/oneconnect { }',
 access:profiles+' /Common/qa_missing_access { }'
}))sample('profile/'+key,service.replace(profiles,value));
for(const [key,value] of Object.entries({
 none:'',unbound:'source-address-translation { type snat }',
 missing:'source-address-translation { type snat pool /Common/qa_missing }',
 disabled:'source-address-translation { type none }'
}))sample('snat/'+key,service.replace(snat,value));
sample('snat/pool','ltm snatpool /Common/qa_snat { members { 192.0.2.101 192.0.2.102 } }\n'+service.replace(snat,'source-address-translation { type snat pool /Common/qa_snat }'));
for(const [attribute,values] of Object.entries({'connection-limit':[0,1,100,-1,4294967295,4294967296],'ratio':[0,1,65535,65536],'priority-group':[0,1,65535,65536]})){
 for(const n of values)sample('member/'+attribute+'-'+n,service.replace('8443 { address','8443 { '+attribute+' '+n+' address'));
}
for(const port of [0,1,80,65535,65536])sample('port/'+port,service.replace('91:443','91:'+port));
for(const value of ['0.0.0.0/0','192.0.2.0/24','192.0.2.1/33','2001:db8::/64'])sample('source/'+value,add(service,'source '+value));
for(const n of [0,1,2,3])sample('pool/min-active-'+n,service.replace('members {','min-active-members '+n+' members {'));
sample('vlan/missing',add(service,'vlans { /Common/qa_vlan } vlans-enabled'));
sample('vlan/attached','net vlan /Common/qa_vlan { tag 312 }\n'+add(service,'vlans { /Common/qa_vlan } vlans-enabled'));
const serviceCases=Object.freeze(rows.map(Object.freeze));
const serviceDigest=sha(JSON.stringify(rows));

// Full factorial with six service switches, followed by focused boundaries.
const variants=[];
function variant(label,body){
 const text=body+'\n';
 const sha256=sha(text);
 if(text.includes("'")||[...rows,...variants].some(r=>r.module===label||r.sha256===sha256))throw Error('Duplicate '+label);
 variants.push({module:label,index:0,text,sha256});
}
const published=binding.replace('rules { all ', 'rules { qa_default ');
for(const row of rows.filter(r=>r.module.startsWith('waf/')&&r.text.includes('rules { all '))){
 variant(row.module.replace('waf/','binding/'),row.text.trimEnd().replace('rules { all ','rules { qa_default '));
}
for(const kind of ['member','node']){
 const body=service.replace('round-robin','weighted-least-connections-'+kind);
 for(const count of [1,2]){
   const updated=nodes.slice(0,count).reduce((s,node,i)=>kind==='node'
     ?s.replace(node,add(node,'connection-limit 100'))
     :s.replace('qa_'+['a','b'][i]+':8443 {','qa_'+['a','b'][i]+':8443 { connection-limit 100'),body);
   variant('weighted/'+kind+'-'+count,updated);
 }
}
for(let mask=0;mask<64;mask++){
 const selected=['/Common/tcp { }',mask&1?'/Common/http { }':'',mask&2?'/Common/clientssl { context clientside }':'',mask&4?'/Common/serverssl { context serverside }':''].filter(Boolean).join(' ');
 const listener=vs.replace(profiles,selected).replace(cookie,mask&8?cookie:'').replace(snat,mask&16?snat:'').replace('91:443','92:443');
 const body=[...nodes,pool,listener].join('\n');
 variant('factor/'+mask.toString(2).padStart(6,'0'),mask&32?waf+'\n'+published+'\n'+add(body,attach):body);
}
for(const count of [0,1,2,3]){
 variant('monitor/quorum-'+count,service.replace('monitor /Common/https','monitor min '+count+' of { /Common/https /Common/tcp }'));
}
for(const source of ['192.0.2.0/0','192.0.2.1/24','192.0.2.1/32','192.0.2.1','192.0.2.1/255.255.255.0','0.0.0.0/33','2001:db8::/128'])variant('source-extra/'+source,add(service,'source '+source));
for(const value of ['none','reset','drop','reselect','invalid'])variant('service-down/'+value,service.replace('members {','service-down-action '+value+' members {'));
for(const name of ['qa_missing','tcp','http','https'])variant('node-monitor/'+name,service.replace(nodes[0],add(nodes[0],'monitor /Common/'+name)));
for(const mode of ['user-disabled','user-enabled','monitor-enabled','monitor-disabled','invalid'])variant('session/'+mode,service.replace('8443 { address','8443 { session '+mode+' address'));
for(const value of ['user-down','user-up','up','down','invalid'])variant('state/'+value,service.replace('8443 { address','8443 { state '+value+' address'));
for(const value of ['enabled','disabled'])variant('translate/'+value,add(service,'translate-address '+value+' translate-port '+value));
const variantCases=Object.freeze(variants.map(Object.freeze));
const variantDigest=sha(JSON.stringify(variants));

// Keep the failed attachment controls above. Only this series supplies websecurity.
const web=[];
function webCase(module,body){
 const text=body.trimEnd()+'\n';
 const sha256=sha(text);
 if(text.includes("'")||[...rows,...variants,...web].some(r=>r.module===module||r.sha256===sha256))throw Error(module);
 web.push({module,index:0,text,sha256});
}
for(const row of variants.filter(r=>r.module.startsWith('binding/')||r.module.startsWith('factor/1'))){
 const body=row.text.replace('profiles { /Common/tcp','profiles { /Common/websecurity { } /Common/tcp');
 webCase('web/'+row.module,body);
}
const app=web[0].text;
webCase('web/missing-profile',app.replace('/Common/websecurity','/Common/qa_missing'));
webCase('web/disabled-action',app.replace('asm enable policy /Common/qa_waf','asm disable'));
for(const blocking of ['enabled','disabled']){
 webCase('web/blocking-'+blocking,app.replace('{ active }','{ active policy-type security blocking-mode '+blocking+' }'));
}
webCase('web/custom-profile','ltm profile web-security /Common/qa_security { defaults-from /Common/websecurity }\n'+app.replace('/Common/websecurity','/Common/qa_security'));
webCase('web/swap-policy',waf.replace('qa_waf','qa_alternative')+'\n'+app.replace('policy /Common/qa_waf }','policy /Common/qa_alternative }'));
webCase('web/no-snat',app.replace(snat,''));
webCase('web/no-cookie',app.replace(cookie,''));
webCase('web/no-serverssl',app.replace('/Common/serverssl { context serverside }',''));
webCase('web/custom-http','ltm profile http /Common/qa_http { defaults-from /Common/http insert-xforwarded-for enabled }\n'+app.replace('/Common/http { }','/Common/qa_http { }'));
const webCases=Object.freeze(web.map(Object.freeze));
const webDigest=sha(JSON.stringify(web));
return {serviceCases,variantCases,webCases,serviceDigest,variantDigest,webDigest};
}
