import {priorityExamples} from './rc91-priority-examples.mjs';

// Vary the location and completeness of the limits, keeping the chosen
// scheduling algorithm in place. Every row uses the same three static nodes.
export function weightExamples(){
 const rows=[],examples=priorityExamples();
 for(const level of ['member','node']){
  const original=examples.find(e=>e.id==='method-weighted-least-connections-'+level).text;
  const other=level==='node'?'member':'node';
  const emit=(id,limits,additional={})=>{
   const text=original.replace(/ltm node \/Common\/tier91_([abc]) \{ address [0-9.]+|\/Common\/tier91_([abc]):8080 \{ address [0-9.]+ priority-group [0-9]+/g,
    (line,node,member)=>{
     const side=node||member;
     const n=((node?'node':'member')===level?limits:additional)[side];
     return line+(n==null?'':' connection-limit '+n);
    });
   rows.push(Object.freeze({id:level+'-'+id,text}));
  };
  for(let mask=1;mask<8;mask++){
   const names=Array.from('abc').filter((_,i)=>(mask>>i)&1);
   emit('set-'+names.join(''),Object.fromEntries(names.map(s=>[s,100])));
  }
  const full={a:100,b:100,c:100};
  emit('only-'+other,{},full);
  emit('mixed',{a:100,b:100},{c:100});
  emit('both',full,full);
  for(const n of [0,1,65535,65536,2147483647,2147483648,4294967295,4294967296,-1]){
   emit('value-'+n,{...full,a:n});
  }
 }
 return Object.freeze(rows);
}
