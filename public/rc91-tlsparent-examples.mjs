// Separate an explicitly required default from its use as an inherited parent.
import {hostnamesExamples} from './rc91-hostnames-examples.mjs';
export function tlsparentExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const catalog=hostnamesExamples(),rows=[];
 for(const group of ['client','server']){
  const names=key=>catalog.find(r=>r.id===group+'-'+key).text.replaceAll('host91_','base91_');
  const single=names('single-both'),parent=names('override-require');
  const bare=single.replace('server-name shop.example.invalid ','');
  const custom=name=>bare.replace('sni-default true','server-name '+name+' sni-default true');
  const inherited=name=>parent.replace(group+'_parent { defaults-from /Common/'+group+'ssl ',
    group+'_parent { defaults-from /Common/'+group+'ssl server-name '+name+' ');
  const detach=text=>text.replace(' /Common/base91_'+group+'_a { context '+group+'side }','');
  const add=(key,text)=>rows.push(Object.freeze({id:group+'-'+key,group,text}));
  add('standard',single);
  add('unset',bare);
  add('none',custom('none'));
  add('wildcard',custom('*.example.invalid'));
  add('detached',detach(bare));
  add('detached-named',detach(single));
  add('parent',parent);
  add('parent-named',inherited('root.example.invalid'));
  add('parent-none',inherited('none'));
  add('parent-wildcard',inherited('*.example.invalid'));
  add('parent-optional',parent.replace('sni-default true sni-require true','sni-default true sni-require false'));
  add('parent-disabled',inherited('root.example.invalid').replace('sni-default true sni-require true','sni-default false sni-require true'));
 }
 return Object.freeze(rows);
}

export function tlsparentPair(text){
 const rows=tlsparentExamples(),row=rows.find(r=>r.text===text);
 if(!row)return null;
 const disabled=row.id.endsWith('-parent-disabled');
 if(!disabled&&!row.id.startsWith('client-parent'))return null;
 if(row.group==='server')return ['Make the parent a default when it requires SNI.',
  rows.find(r=>r.id==='server-parent-named').text];
 return [(disabled?'Make a profile requiring SNI the default. ':'Declare the parent before its children. ')+
  'This comparison simplifies the example to one named default without the custom parent.',
  rows.find(r=>r.id==='client-standard').text];
}
