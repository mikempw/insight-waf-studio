// The TMUI message routing option is represented by a profile attachment.
// Compare it to the rejected virtual-server property in the original set.
import {h2Examples} from './rc91-h2-examples.mjs';

export function h2routerExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const source=h2Examples(),rows=[];
 for(const group of ['clear','terminating','bridge','origin']){
  const service=key=>source.find(r=>r.id===group+'-'+key).text.replaceAll('h2lab_','h2r_');
  const add=(key,label,base='standard',context='all',custom=false)=>{
   let text=service(base);
   if(context)text=text.replace(' profiles { ',' profiles { /Common/httprouter { context '+context+' } ');
   if(custom)text=text.replace('ltm virtual ','ltm profile http /Common/h2r_http { defaults-from /Common/http }\nltm virtual ')
    .replace('/Common/http { context all }','/Common/h2r_http { context all }');
   rows.push(Object.freeze({group,id:group+'-router'+key,label,text}));
  };
  add('standard','Router with client HTTP/2');
  add('server','Router with server HTTP/2','server');
  add('both','Router with HTTP/2 on both sides','both');
  add('http','Router with HTTP only','http');
  add('reuse','Router with OneConnect','reuse');
  add('httpreuse','Router and OneConnect without HTTP/2','reusehttp');
  add('nohttp','Router without HTTP profile','nohttp');
  add('front','Client-side router','standard','clientside');
  add('back','Server-side router','standard','serverside');
  add('gateway','Router with server-side HTTP','gateway');
  add('custom','Custom HTTP with client HTTP/2','standard',null,true);
  add('customhttp','Custom HTTP without HTTP/2','http',null,true);
  add('customboth','Router and custom HTTP with HTTP/2 on both sides','both','all',true);
  add('plain','HTTP without a router','http',null);
  add('client','Client HTTP/2 without a router','standard',null);
  add('ssl','Router with upstream SNI enabled','sni');
 }
 return Object.freeze(rows);
}
