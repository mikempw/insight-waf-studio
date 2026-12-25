// Separate holdouts for renamed and renumbered services and self IP
// defaults. These cases do not appear as picker presets.
import {gatewaysExamples} from '../public/rc91-gateways-examples.mjs';

const selected=new Set(['standard','connected','mixed','split','specific','lower','no-route',
 'front','self','outside','recursive','host-bits','back-missing','tag','pool','snat','source']);
export function gatewaycustomExamples(){
 if(arguments.length)throw Error('Fixed gateway controls only');
 const rows=[];
 for(const row of gatewaysExamples().filter(r=>selected.has(r.key))){
  const {group,key}=row;
  const text=row.text.replaceAll('gw91_','svc91_').replaceAll('2811','3071').replaceAll('2812','3072')
   .replaceAll(':8080',':9080').replace('192.0.2.91:80 ','192.0.2.190:8181 ')
   .replace('192.0.2.91:443 ','192.0.2.190:9443 ')
   .replaceAll('192.0.2.1/24','192.0.2.240/24').replaceAll('198.51.100.1/24','198.51.100.240/24')
   .replaceAll('gw 198.51.100.1 ','gw 198.51.100.240 ').replaceAll('gw 198.51.100.2 ','gw 198.51.100.241 ')
   .replaceAll('gw 198.51.100.3 ','gw 198.51.100.242 ').replaceAll('gw 192.0.2.2 ','gw 192.0.2.241 ')
   .replaceAll('.131 ','.198 ').replaceAll('.11 ','.54 ')
   .replaceAll('192.0.2.','198.18.42.').replaceAll('198.51.100.','198.18.43.').replaceAll('203.0.113.','198.18.44.');
  rows.push(Object.freeze({...row,id:'changed-'+row.id,text}));
  if(key!=='standard')continue;
  for(const where of ['front','back','both']){
   const lines=text.split('\n').map(line=>line.startsWith('net self ')&&
    (where==='both'||line.includes('svc91_'+where+' '))?line.replace(' allow-service none',''):line);
   rows.push(Object.freeze({id:'changed-'+group+'-omit-'+where,key:'omit-'+where,group,
    label:'Omit self IP defaults on '+where,text:lines.join('\n')}));
  }
 }
 return Object.freeze(rows);
}
