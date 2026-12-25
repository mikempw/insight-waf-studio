// Fixed multi-module declarations, with and without stock cookie persistence.
import {persistenceExamples} from './rc91-persistence-examples.mjs';
import {httpoptionsExamples} from './rc91-httpoptions-examples.mjs';

export function httpchainsExamples(){
 const rows=[],options=httpoptionsExamples(),services=persistenceExamples();
 for(const group of ['waf','access','combined']){
  for(const mode of ['plain','cookie']){
   const prefix=group+'-'+mode;
   const service=services.find(r=>r.id===prefix).text.replace('/Common/http { }','/Common/stick91_front { }');
   for(const key of ['default','insert-xforwarded-for-enabled','accept-xff-enabled','forward','configured',
    'explicit','transparent','response-chunking-unchunk','response-chunking-selective','request-chunking-unchunk',
    'redirect-rewrite-invalid','oneconnect-transformations-invalid','wrong','missing']){
    const source=options.find(r=>r.id==='https-'+key);
    const text=source.text.split('\n')[0]+'\n'+service;
    rows.push(Object.freeze({group,mode,key,id:prefix+'-'+key,text,label:source.label}));
   }
  }
 }
 return Object.freeze(rows);
}
