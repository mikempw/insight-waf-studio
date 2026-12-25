// Fixed service fixtures. The TMSH lists are compared with the original
// lab scripts in tests. No customer command or target is accepted here.
import {dual,dualUndo} from './rc91-http-vectors.mjs';
const profile=name=>'/Common/'+name+' { context all }';
const primary=(name,setting='yes')=>'/Common/'+name+' { default '+setting+' }';
export function affinityVectors(){
 if(arguments.length)throw Error('Fixed affinity controls only');
 const rows=[];
 const service=(id,profiles,persist='',fallback='',protocol='tcp',undo=false)=>{
  const opts=[profiles.split(' ').map(profile).join(' ')+' }',
   persist&&'persist replace-all-with { '+persist+' }',
   fallback&&'fallback-persistence /Common/'+fallback].filter(Boolean).join(' ');
  const vip=dual[7].replace('ip-protocol tcp','ip-protocol '+protocol)
   .replace(profile('tcp')+' '+profile('http')+' }',opts);
  const commands=[...dual.slice(0,7),vip];
  rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
  if(undo)rows.push(Object.freeze({id:id+'-combined',commands:Object.freeze([...commands,...dualUndo])}));
 };
 const src=primary('source_addr'),cookie=primary('cookie');
 service('source','tcp http',src,'','tcp',true);
 service('fast','fasthttp','','','tcp',true);
 for(const [id,profiles] of [['normal','tcp http'],['fast','fasthttp'],['tcp','tcp']]){
  if(id!=='normal')service(id+'-source',profiles,src);
  service(id+'-source-no',profiles,primary('source_addr','no'));
  service(id+'-cookie',profiles,cookie);
  service(id+'-cookie-source',profiles,cookie,'source_addr');
  service(id+'-same',profiles,src,'source_addr');
  service(id+'-fallback',profiles,'','source_addr');
  service(id+'-reverse',profiles,src,'cookie');
  service(id+'-absent',profiles,primary('qa_missing'));
  service(id+'-two',profiles,src+' '+cookie);
 }
 service('fast-tcp','tcp fasthttp');
 service('fast-http','fasthttp http');
 service('fast-udp','fasthttp','','','udp');
 service('udp-source','udp',src,'','udp');
 service('udp-cookie','udp',cookie,'','udp');
 service('udp-fast','udp fasthttp','','','udp');
 for(const [id,fields] of [['client','context clientside'],['server','context serverside'],['implicit',''],['split','context clientside } /Common/fasthttp { context serverside']]){
  const commands=rows.find(r=>r.id==='fast').commands.map(line=>line.replace(profile('fasthttp'),'/Common/fasthttp { '+fields+' }'));
  rows.push(Object.freeze({id:'fast-'+id,commands:Object.freeze(commands)}));
 }
 return Object.freeze(rows);
}
