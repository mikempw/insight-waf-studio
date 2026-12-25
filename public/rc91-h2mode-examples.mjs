// Separate transport, HTTP context and MRF dependencies from TLS.
import {h2Examples} from './rc91-h2-examples.mjs';

export function h2modeExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const catalog=h2Examples(),rows=[];
 for(const group of ['clear','terminating']){
  const source=id=>catalog.find(r=>r.id===group+'-'+id).text.replaceAll('h2lab_','h2mode_');
  const add=(key,text)=>rows.push(Object.freeze({id:group+'-'+key,group,text}));
  const h1=source('http'),h2=source('standard');
  const strip=(text,name)=>text.replace(new RegExp(' /Common/'+name+' \\{ [^{}]*\\}'),'');
  const only=strip(h1,'http');
  const mrf=(text,value='enabled')=>text.replace(' source-address-translation ',' http-mrf-routing '+value+' source-address-translation ');
  const one=text=>text.replace(' profiles { ',' profiles { /Common/oneconnect { } ');
  const tcp=text=>strip(text,'tcp');
  const http=(text,side)=>text.replace('/Common/http { context all }','/Common/http { context '+side+' }');
  add('http',h1);
  add('h2',h2);
  add('tcp',only);
  add('h1front',http(h1,'clientside'));
  add('h1back',http(h1,'serverside'));
  add('mrffront',mrf(http(h1,'clientside')));
  add('mrfback',mrf(http(h1,'serverside')));
  add('h2front',mrf(http(h2,'clientside')));
  add('h2back',mrf(http(h2,'serverside')));
  add('nohttp',mrf(strip(h2,'http')));
  add('mrftcp',mrf(only));
  add('mrfoff',mrf(only,'disabled'));
  add('mrfhttp',mrf(h1));
  add('mrfreuse',mrf(one(h1)));
  add('mrfh2',mrf(h2));
  add('mrfbad',mrf(h1,'invalid'));
  add('notcp',tcp(h1));
  add('h2notcp',tcp(h2));
  add('mrfnotcp',mrf(tcp(h2)));
  add('reuse',one(h1));
  add('reusenotcp',one(tcp(h1)));
  add('reusenohttp',one(only));
  add('reuseh2nohttp',one(strip(h2,'http')));
  add('fast',tcp(h1).replace(' profiles { ',' profiles { /Common/fastL4 { } '));
  for(const side of ['clientside','serverside']){
   const directional=text=>text.replace('tcp { }','tcp { context '+side+' }');
   add('tcp'+side,directional(h2));
   add('reuse'+side,one(h1).replace('oneconnect { }','oneconnect { context '+side+' }'));
   add('both'+side,http(source('both'),side));
   add('back'+side,http(source('server'),side));
  }
 }
 return Object.freeze(rows);
}

export function h2modePair(text){
 const rows=h2modeExamples(),row=rows.find(r=>r.text===text);
 if(!row)return null;
 const {group,id}=row,key=id.slice(group.length+1);
 if(['http','tcp','notcp','reuse','reusenotcp','reusenohttp'].includes(key)||
    (group==='clear'?key==='fast':['h2','h2notcp'].includes(key)))return null;
 const syntax=row.text.includes(' http-mrf-routing ');
 const usesH2=row.text.includes(' /Common/http2 ');
 const reuse=row.text.includes(' /Common/oneconnect ');
 const corrected=reuse?'reuse':usesH2&&group==='terminating'?'h2':['mrftcp','mrfoff'].includes(key)?'tcp':'http';
 const advice=[
  syntax?'Remove the unsupported http-mrf-routing property. This comparison omits message routing.':'',
  key==='fast'?'Use standard TCP for this client TLS listener.':'',
  reuse?'Apply OneConnect on both sides.':'',
  usesH2?(corrected==='h2'?'Use TCP and HTTP on both sides with client-side HTTP/2.':'This comparison removes HTTP/2 and retains HTTP on both sides.'):
   corrected==='http'?'Use HTTP on both sides.':''
 ].filter(Boolean).join(' ');
 return [advice,rows.find(r=>r.id===group+'-'+corrected).text];
}
