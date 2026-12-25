import {methodsExamples} from './rc91-methods-examples.mjs';

// Compare explicit WAF choices on requests that miss the first rule.
// Neither variant is a recommendation to change protection.
export function methodguardExamples(){
 const rows=[];
 for(const {id,text} of methodsExamples()){
  const group=id.split('-')[0],key=id.slice(group.length+1);
  if(!['waf','secure'].includes(group))continue;
  function add(name,action){
   const forward='forward select pool /Common/method91_main';
   const actions='actions { 0 { '+action+' } 1 { '+forward+' } }';
   const change=key==='first'||key==='fallback'?
    text.replace('actions { 0 { '+forward+' } }',actions):
    text.replace(' } strategy /Common/first-match',' otherwise { ordinal 1 '+actions+' } } strategy /Common/first-match');
   rows.push(Object.freeze({id:group+'-'+name+'-'+key,text:change}));
  }
  // The POST case already includes this same fallback here.
  if(key!=='fallback')add('guard','asm enable policy /Common/method91_guard');
  if(['post','get','both','several','except'].includes(key))add('disable','asm disable');
 }
 return Object.freeze(rows);
}
