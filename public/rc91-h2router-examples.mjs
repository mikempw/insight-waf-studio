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

export function h2routerPair(text){
 const rows=h2routerExamples(),row=rows.find(r=>r.text===text);
 if(!row)return null;
 const {group,id}=row,key=id.slice(group.length+'-router'.length);
 const tls=group==='terminating'||group==='bridge';
 if(['http','customhttp','plain'].includes(key)||tls&&['standard','custom','client','ssl'].includes(key))return null;
 const use=key==='httpreuse'||!tls?'http':'standard';
 const custom=key==='custom'||key==='customboth';
 const target=custom?(key==='custom'||!tls?'customhttp':'custom'):
  key==='client'?'plain':use;
 const advice=[
  ['front','back'].includes(key)?'Apply the HTTP router to both sides.':'',
  ['reuse','httpreuse'].includes(key)?'Remove OneConnect when using this HTTP router.':'',
  custom&&key==='customboth'?'This comparison keeps the custom HTTP profile and omits the router.':'',
  ['nohttp','gateway'].includes(key)?'Attach HTTP on both sides.':'',
  ['http','customhttp','plain'].includes(target)?
   (key==='httpreuse'?'':'Use HTTP without HTTP/2 on this listener.'):'Use HTTP/2 on the client side only.',
  key==='ssl'?'This comparison also removes upstream SNI selection.':''
 ].filter(Boolean).join(' ');
 return [advice,rows.find(r=>r.id===group+'-router'+target).text];
}
