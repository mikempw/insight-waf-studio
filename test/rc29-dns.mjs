import {declaration} from './rc29-asm-lab.mjs';

export function buildDns(cases,digest){
 const original=key=>cases.filter(c=>c.module===key).map(c=>c.text.trimEnd());
 const [dc,pool,missing,pair,listener]=original('gtm');
 const [profile,unknown]=original('ltm-dns');
 const sets={};
 function add(name,items){
   const rows=items.map((body,index)=>{
     const text=body+'\n';
     if(text.includes("'"))throw Error('Unsafe delimiter');
     return {module:name,index,text,sha256:digest(text)};
   });
   sets[name]={rows,pin:digest(JSON.stringify(rows))};
 }
 add('dns',[dc,pool,missing,pair,listener,
   ...['aaaa','cname','mx','naptr','srv'].map(type=>pair.replaceAll(' a /Common/',' '+type+' /Common/'))]);
 const vip=transport=>'ltm virtual /Common/qa_listener_'+transport+' { destination /Common/198.51.100.25:53 ip-protocol '+transport+' profiles { /Common/'+transport+' { } /Common/qa_dns { } } }';
 add('dns-ltm',[profile,unknown,...['udp','tcp'].flatMap(p=>[vip(p),profile+'\n'+vip(p)]),
   [pair,profile,vip('udp'),vip('tcp')].join('\n')]);
 const waf=declaration.trimEnd();
 add('waf',[...original('asm'),waf.replace(' /Common/websecurity { context all }',''),waf]);
 add('waf-dns',[pair+'\n'+waf,[pair,profile,vip('udp'),vip('tcp'),waf].join('\n')]);
 return sets;
}
