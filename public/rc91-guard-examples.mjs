import {wafExamples} from './rc91-waf-examples.mjs';

// Counterfactuals for the missing ASM fallback. Keep the original condition,
// service profiles and ordering. Change only the named setting in controls.
export function guardExamples(){
 const out=[];
 for(const {id,text} of wafExamples()){
  const [family,...rest]=id.split('-'),variant=rest.join('-');
  if(family==='global'||['default-enable','default-disable','except-shop','disable'].includes(variant))continue;
  const add=(key,body)=>out.push(Object.freeze({id:family+'-guard-'+key,text:body}));
  const enable='asm enable policy /Common/waf91_guard';
  const insert=(source,action,ordinal=1)=>source.replace(' } strategy /Common/',
   ' other { ordinal '+ordinal+' actions { 0 { '+action+' } } } } strategy /Common/');
  const full=insert(text,enable);
  if(variant!=='standard')add(variant,full);
  if(variant==='standard'){
   add('empty-conditions',full.replace('other { ordinal 1 actions','other { ordinal 1 conditions { } actions'));
   add('tie',full.replace('other { ordinal 1','other { ordinal 0'));
   add('fallback-first',insert(text.replace('protect { ordinal 0','protect { ordinal 1'),enable,0));
   add('gap',insert(text,enable,10));
   add('second-condition',full.replace('other { ordinal 1 actions','other { ordinal 1 conditions { 0 { http-uri path starts-with values { / } } } actions'));
   if(family==='combined'){
    add('pool-only',insert(text,'forward select pool /Common/waf91_main'));
    add('pool-and-waf',full.replace('other { ordinal 1 actions { 0 { '+enable+' } }','other { ordinal 1 actions { 0 { '+enable+' } 1 { forward select pool /Common/waf91_main } }'));
   }
  }
 }
 return Object.freeze(out);
}
