// Compare queue prerequisites without changing the virtual server or port.
import {limitsExamples} from './rc91-limits-examples.mjs';

export function ceilingsExamples(){
 if(arguments.length)throw Error('Fixed queue settings only');
 const base=limitsExamples().find(r=>r.id==='queue-none').text.replaceAll('health91_','ceiling91_');
 const rows=[];
 for(const group of ['enabled','disabled']){
  const add=(key,members='',nodes='',vip=false,empty=false)=>{
   let text=base.replace('queue-on-connection-limit enabled','queue-on-connection-limit '+group);
   if(empty)text=text.replace(/ members \{ .+ \} min-active-members 1 /,' ');
   if(vip)text=text.replace(' ip-protocol tcp ',' connection-limit 60 ip-protocol tcp ');
   for(const [i,id] of ['a','b','c'].entries()){
    const value=x=>x==='+'?20:0;
    if(['+','0'].includes(members[i])){
     const before='/Common/ceiling91_'+id+':8080 {';
     text=text.replace(before,before+' connection-limit '+value(members[i]));
    }
    if(['+','0'].includes(nodes[i])){
     const before='ltm node /Common/ceiling91_'+id+' {';
     text=text.replace(before,before+' connection-limit '+value(nodes[i]));
    }
   }
   rows.push(Object.freeze({id:group+'-'+key,group,text}));
  };
  add('none');
  add('every','+++');
  add('zero','000');
  add('first','+');
  add('last','..+');
  add('preferred','++');
  add('partial-zero','+00');
  add('nodes','','+++');
  add('first-node','','+');
  add('node-zero','','000');
  add('inherited','000','+++');
  add('mixed','+..','.++');
  add('both','+++','+++');
  add('listener','','',true);
  add('listener-member','+++','',true);
  add('empty','','',false,true);
 }
 return Object.freeze(rows);
}

export function ceilingPair(proposal){
 const examples=ceilingsExamples();
 const source=examples.find(r=>r.text===proposal&&r.group==='enabled');
 if(!source)return null;
 const disabled=examples.find(r=>r.id===source.id.replace('enabled-','disabled-'));
 if(!disabled)return null;
 return ['Set a positive connection limit on a member or its node, or disable queuing. This example disables queuing while keeping the same members and limits.',disabled.text];
}
