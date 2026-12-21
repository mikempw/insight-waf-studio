import {createHash} from 'node:crypto';
const hash=s=>createHash('sha256').update(s).digest('hex');
const modes={
 tcp:['tcp'],udp:['udp'],'fast-tcp':['fastL4'],'fast-udp':['fastL4'],
 http:['tcp','http'],https:['tcp','http','clientssl','serverssl'],
 fasthttp:['fasthttp'],forward:['fastL4'],reject:[]
};
export const serviceDimensions=['family','mode','persistence','snat'];
export function serviceDependencies(label){
 const [,,mode,persist,snat]=label.split('/');
 const edges=modes[mode].map(name=>['qa_front',name]);
 if(!['forward','reject'].includes(mode)){
   edges.push(['qa_front','qa_origin'],['qa_origin','qa_n1'],['qa_origin','qa_n2']);
 }
 if(persist!=='none')edges.push(['qa_front',persist]);
 if(snat==='snat')edges.push(['qa_front','qa_snat']);
 return edges;
}
export const services=[];
for(const family of ['ipv4','ipv6']){
 const v6=family==='ipv6';
 const addr=n=>v6?'2001:db8:2::'+n:'192.0.2.'+n;
 const vip=v6?'2001:db8:1::91.443':'198.51.100.91:443';
 const source=v6?'2001:db8:3::/64':'203.0.113.0/24';
 for(const [mode,profiles] of Object.entries(modes)){
   const proto=mode.endsWith('udp')?'udp':'tcp';
   const pooled=!['forward','reject'].includes(mode);
   const persistence=pooled?['none','source_addr']:['none'];
   if(['http','https'].includes(mode))persistence.push('cookie');
   for(const persist of persistence)for(const snat of pooled?['none','automap','snat']:['none']){
     const lines=[];
     if(pooled){
       for(const n of [1,2])lines.push('ltm node /Common/qa_n'+n+' { address '+addr(n)+' }');
       const members=[1,2].map(n=>'/Common/qa_n'+n+':8443 { address '+addr(n)+' }').join(' ');
       lines.push('ltm pool /Common/qa_origin { members { '+members+' } }');
     }
     if(snat==='snat')lines.push('ltm snatpool /Common/qa_snat { members { '+addr(3)+' '+addr(4)+' } }');
     const options=['destination /Common/'+vip,'source '+source,'ip-protocol '+proto];
     if(pooled)options.push('pool /Common/qa_origin');
     else options.push(mode==='forward'?'ip-forward translate-address disabled translate-port disabled':'reject');
     if(profiles.length)options.push('profiles { '+profiles.map(p=>'/Common/'+p+' { '+(p==='clientssl'?'context clientside ':p==='serverssl'?'context serverside ':'')+'}').join(' ')+' }');
     if(persist!=='none')options.push('persist { /Common/'+persist+' { default yes } }');
     if(pooled)options.push('source-address-translation { type '+snat+(snat==='snat'?' pool /Common/qa_snat':'')+' }');
     lines.push('ltm virtual /Common/qa_front { '+options.join(' ')+' }');
     const text=lines.join('\n')+'\n';
     const module=['modes',family,mode,persist,snat].join('/');
     if(text.includes("'"))throw Error('Invalid fixture');
     services.push({module,index:services.length,text,sha256:hash(text)});
   }
 }
}
export const servicePin=hash(JSON.stringify(services));
