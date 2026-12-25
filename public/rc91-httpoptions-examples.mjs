// Fixed lab services for comparing explicit HTTP profile options.
import {persistenceExamples} from './rc91-persistence-examples.mjs';

export function httpoptionsExamples(){
 const rows=[],profile='/Common/stick91_front';
 for(const group of ['http','https']){
  const service=persistenceExamples().find(row=>row.id===group+'-plain').text
   .replace('/Common/http { }',profile+' { }');
  function add(key,label,settings,edit=s=>s){
   const text=edit('ltm profile http '+profile+' { defaults-from /Common/http'+(settings?' '+settings:'')+' }\n'+service);
   rows.push(Object.freeze({id:group+'-'+key,text,group,label}));
  }
  add('default','Inherit the HTTP parent','');
  for(const [field,values] of [
   ['insert-xforwarded-for',['enabled','disabled','invalid']],
   ['accept-xff',['enabled','disabled','invalid']],
   ['oneconnect-transformations',['enabled','disabled','invalid']],
   ['proxy-type',['reverse','explicit','transparent','invalid']],
   ['redirect-rewrite',['all','matching','nodes','none','invalid']],
   ['request-chunking',['rechunk','sustain','unchunk','preserve','selective','invalid']],
   ['response-chunking',['rechunk','sustain','unchunk','preserve','selective','invalid']]
  ]) for(const value of values)add(field+'-'+value,field+' '+value,field+' '+value);
  const insert='insert-xforwarded-for enabled', accept='accept-xff enabled';
  const settings=insert+' accept-xff disabled oneconnect-transformations enabled proxy-type reverse redirect-rewrite matching request-chunking rechunk response-chunking rechunk';
  add('forward','Insert and accept forwarded addresses',insert+' '+accept);
  add('off','Disable both address options','insert-xforwarded-for disabled accept-xff disabled');
  add('configured','Explicit reverse proxy settings',settings);
  add('explicit','Explicit proxy with header and body options',settings.replace('reverse','explicit'));
  add('transparent','Transparent proxy with header and body options',settings.replace('reverse','transparent'));
  add('reuse','With a OneConnect profile',settings,s=>s.replace('/Common/tcp { }','/Common/tcp { } /Common/oneconnect { }'));
  add('repeat','Two insertion settings',insert+' insert-xforwarded-for disabled');
  add('missing','Unknown HTTP parent',insert,s=>s.replace('/Common/http','/Common/stick91_absent'));
  add('wrong','TCP parent on an HTTP profile',insert,s=>s.replace('/Common/http','/Common/tcp'));
  add('unattached','Custom profile left unattached',insert,s=>s.replace(profile+' { }','/Common/http { }'));
  add('absent','Missing HTTP profile on the service',insert,s=>s.replace(profile+' { }','/Common/stick91_absent { }'));
  add('both','Attach built-in and custom HTTP profiles',insert,s=>s.replace(profile+' { }','/Common/http { } '+profile+' { }'));
  for(const side of ['clientside','serverside','all'])add('side-'+side,'HTTP context '+side,settings,
   s=>s.replace(profile+' { }',profile+' { context '+side+' }'));
  add('no-parent','Omit parent',insert,s=>s.replace('defaults-from /Common/http ',''));
  add('no-tcp','Omit TCP profile',settings,s=>s.replace('/Common/tcp { } ',''));
 }
 return Object.freeze(rows);
}
