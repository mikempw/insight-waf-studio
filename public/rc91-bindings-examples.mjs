import {edgeExamples} from './rc91-edge-examples.mjs';

// Cross the missing reference names, consumer order and shared endpoints.
// All three consumers remain present. Only their bindings and order vary.
export function bindingsExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[];
 const source=edgeExamples().find(row=>row.id==='shared-standard').text.replaceAll('edge91','bind91');
 for(const group of ['webfirst','dnsfirst','splitport','splitip','staged']){
  const lines=source.trimEnd().split('\n');
  if(group==='dnsfirst'){
   const vip=lines.findIndex(l=>l.startsWith('ltm virtual '));
   lines.push(...lines.splice(vip,1));
  }
  const alternatives=[
   ['standard',{}],['web',{vip:'missing'}],['udp',{listener_udp:'absent'}],
   ['tcp',{listener_tcp:'absent'}],['both',{listener_udp:'absent',listener_tcp:'missing'}],
   ['all',{vip:'missing',listener_udp:'absent',listener_tcp:'unknown'}]
  ];
  if(group==='webfirst')alternatives.push(
   ['udp-missing',{listener_udp:'missing'}],['tcp-missing',{listener_tcp:'missing'}],
   ['web-absent',{vip:'absent'}],['same',{listener_udp:'absent',listener_tcp:'absent'}]);
  for(const [key,missing] of alternatives){
   const text=lines.map(line=>{
    const role=line.match(/^ltm virtual \/Common\/bind91_(\w+) /)?.[1];
    if(!role)return line;
    if(group==='staged')line=line.replace('fw-enforced-policy','fw-staged-policy');
    if(role==='listener_udp'){
     if(group==='splitport')line=line.replace('203.0.113.53:53','203.0.113.53:5353');
     if(group==='splitip')line=line.replace('203.0.113.53:53','203.0.113.54:53');
    }
    return missing[role]?line.replace('bind91_filter ','bind91_filter_'+missing[role]+' '):line;
   }).join('\n')+'\n';
   rows.push(Object.freeze({id:group+'-'+key,group,text,repair:key==='standard'?null:group+'-standard'}));
  }
 }
 return Object.freeze(rows);
}
