// Additional services on /72 and /73 subnets with renamed objects,
// unrelated host IDs and different listener and pool member ports.
import {vsixExamples} from '../public/rc91-vsix-examples.mjs';

const keys=new Set(['standard','host','override','host-client','self','outside','recursive',
 'host-bits','back-missing','tag','pool','snat','source','connected','mixed','split','specific',
 'lower','upper','no-route','front','subnet','back-host','back-mask','tie','direct-route']);
export function vsixcustomExamples(){
 if(arguments.length)throw Error('Fixed IPv6 controls only');
 const rows=[];
 for(const row of vsixExamples().filter(r=>keys.has(r.key))){
  const text=row.text.replaceAll('vsix91_','edge91_').replaceAll('2911','3011').replaceAll('2912','3012')
   .replaceAll(':8080 ',':9080 ').replace('::90.80 ','::de.8181 ').replace('::90.443 ','::de.9443 ')
   .replaceAll('::1/','::a1/').replaceAll('gw 2001:db8:92::1 ','gw 2001:db8:92::a1 ')
   .replaceAll('::2 ','::c2 ').replaceAll('::3 ','::c3 ').replaceAll('::11','::beef')
   .replaceAll('::131 ','::d4 ').replaceAll('91:','e11:').replaceAll('92:','e12:').replaceAll('93:','e13:')
   .replaceAll(':0:8000::',':0:80::').replaceAll('/64 ','/72 ').replaceAll('/65 ','/73 ');
  rows.push(Object.freeze({...row,id:'changed-'+row.id,text}));
 }
 return Object.freeze(rows);
}
