// Independent controls for inheritance, unattached profiles and name validation.
import {sniExamples} from './rc91-sni-examples.mjs';

export function hostnamesExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[],catalog=sniExamples();
 for(const group of ['client','server']){
  const service=catalog.find(r=>r.id===group+'-standard').text.replaceAll('sni91_','host91_');
  const name='/Common/host91_'+group+'_';
  const kind='ltm profile '+group+'-ssl ';
  const builtin='/Common/'+group+'ssl';
  const fa='server-name shop.example.invalid',fb='server-name api.example.invalid';
  const yes='sni-default true',no='sni-default false',must='sni-require true';
  const def=fa+' '+yes,other=fb+' '+no;
  function add(id,first=def,second=other,parent='',detached=false){
   const profile=(suffix,body,from)=>kind+name+suffix+' { defaults-from '+from+' '+body+' }';
   const lines=service.trimEnd().split('\n');
   const from=parent?name+'parent':builtin;
   const parts=[profile('a',first,from)];
   if(second)parts.push(profile('b',second,from));
   if(parent)parts.push(profile('parent',parent,builtin));
   lines.splice(2,2,...parts);
   if(!second||detached)lines[lines.length-1]=lines.at(-1).replace(' '+name+'b { context '+group+'side }','');
   rows.push(Object.freeze({id:group+'-'+id,group,text:lines.join('\n')+'\n'}));
  }
  add('standard');
  add('single',fa,null);
  add('single-default',def,null);
  add('single-require',fa+' '+must,null);
  add('single-explicit',fa+' '+no+' '+must,null);
  add('single-unnamed',must,null);
  add('single-both',def+' '+must,null);
  add('detached-require',def,other+' '+must,'',true);
  add('inherited',fa,fb,no+' '+must);
  add('override-default',def,fb,no+' '+must);
  add('override-require',fa,other+' sni-require false',yes+' '+must);
  add('both-inherited',fa,fb,yes+' '+must);
  add('parent-require',fa,other,yes+' '+must);
  add('first-unnamed',yes,other);
  add('second-unnamed',def,no);
  add('both-none','server-name none '+yes,'server-name none '+no);
  add('same-wildcard','server-name *.example.invalid '+yes,'server-name *.example.invalid '+no);
  add('prefix-wildcard',def,'server-name api*.example.invalid '+no);
  add('inner-wildcard',def,'server-name api.*.invalid '+no);
  add('ip',def,'server-name 192.0.2.101 '+no);
  add('short',def,'server-name api '+no);
  add('underscore',def,'server-name api_test.example.invalid '+no);
  add('leading-hyphen',def,'server-name -api.example.invalid '+no);
  add('empty-label',def,'server-name api..example.invalid '+no);
  add('trailing-dot',def,'server-name api.example.invalid. '+no);
  add('detached-dot',def,'server-name api.example.invalid. '+no,'',true);
 }
 return Object.freeze(rows);
}

export function hostnamesPair(text){
 const rows=hostnamesExamples(),row=rows.find(r=>r.text===text);
 if(!row)return null;
 const key=row.id.slice(row.group.length+1);
 const invalid=['prefix-wildcard','inner-wildcard','underscore','leading-hyphen','empty-label','trailing-dot','detached-dot'].includes(key);
 const single=['single-require','single-explicit','single-unnamed'].includes(key);
 const shared=['both-none','same-wildcard'].includes(key)&&row.group==='client';
 const required=['detached-require','inherited','override-default','parent-require','both-inherited'].includes(key)||
  row.group==='client'&&key==='override-require';
 if(!invalid&&!single&&!shared&&!required)return null;
 const advice=invalid?'Use a literal domain name with valid labels and no trailing dot. Check detached profiles too.':
  shared?'Set distinct server names for the two client profiles.':
  'Set a name for the default profile. Clear the SNI requirement on other profiles, including inherited settings.';
 const target=single?'single-both':'standard';
 return [advice,rows.find(r=>r.id===row.group+'-'+target).text];
}
