// Fixed priority listeners on the isolated lab networks. Reconstruct the
// two original proposals from the shared fixture without accepting inputs.
import {dual,dualUndo} from './rc91-http-vectors.mjs';

function priority(){
 return dual.with(6,dual[6].replace('members add','min-active-members 1 members add')
  .replace('qa_backend_a:8443','qa_backend_a:8443 { priority-group 10 }')
  .replace('qa_backend_b:8443','qa_backend_b:8443 { priority-group 5 }'));
}
export function dualVectors(){
 if(arguments.length)throw Error('Fixed priority controls only');
 const four=priority();
 const six=four.map(line=>line.replace('198.18.77.1/29','2001:db8:77::1/64')
  .replace('198.18.78.1/29','2001:db8:78::1/64')
  .replace('198.18.78.4','2001:db8:78::4').replace('198.18.78.5','2001:db8:78::5')
  .replace('198.18.77.3:80','2001:db8:77::3.80').replace('198.18.77.0/29','2001:db8:77::/64'));
 const rows=[];
 for(const [id,base,other] of [['four',four,six],['six',six,four]]){
  const add=(suffix,commands)=>rows.push(Object.freeze({id:id+suffix,commands:Object.freeze(commands)}));
  const edit=(suffix,i,a,b)=>add('-'+suffix,base.with(i,base[i].replace(a,b)));
  const v6=id==='six',src=v6?'2001:db8:77::/64':'198.18.77.0/29';
  add('',base);
  add('-combined',[...base,...dualUndo]);
  edit('minimum-two',6,'min-active-members 1','min-active-members 2');
  edit('minimum-three',6,'min-active-members 1','min-active-members 3');
  edit('same-tier',6,'priority-group 5','priority-group 10');
  edit('reverse',6,'priority-group 5','priority-group 15');
  edit('disabled',6,'priority-group 10','priority-group 10 session user-disabled');
  edit('no-translation',7,'type automap','type none');
  edit('source-bits',7,src,v6?'2001:db8:77::4/64':'198.18.77.4/29');
  edit('source-host',7,src,v6?'2001:db8:77::4/128':'198.18.77.4/32');
  edit('host-bare',7,src,v6?'2001:db8:77::4':'198.18.77.4');
  edit('network-bare',7,src,v6?'2001:db8:77::':'198.18.77.0');
  edit('source-any',7,src,v6?'::/0':'0.0.0.0/0');
  edit('source-other',7,src,v6?'198.18.77.0/29':'2001:db8:77::/64');
  edit('network-bits',7,' source ',' mask '+(v6?'ffff:ffff:ffff:ffff::':'255.255.255.248')+' source ');
  edit('host-mask',7,' source ',' mask '+(v6?'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff':'255.255.255.255')+' source ');
  edit('port',7,v6?'::3.80':'3:80',v6?'::3.8080':'3:8080');
  edit('duplicate-node',5,v6?'78::5':'78.5',v6?'78::4':'78.4');
  add('-mixed',base.with(5,other[5]));
  add('-other-pool',base.with(4,other[4]).with(5,other[5]));
  edit('bad-profile',7,'ip-protocol tcp','ip-protocol udp');
  edit('unknown-monitor',6,'/Common/http','/Common/qa_missing');
 }
 return Object.freeze(rows);
}
