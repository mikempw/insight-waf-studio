// Validation-only controls for the two original lab VEs.
import {dual,dualTls,dualUndo} from './rc29-network.mjs';

export function cookieBatches(){
 if(arguments.length)throw Error('Fixed cookie batches only');
 const rows=[];
 function add(id,commands){
  rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
 }
 const cookie='/Common/qa_browser';
 const profile='create ltm persistence cookie '+cookie+' defaults-from /Common/cookie method ';
 for(const [group,topology] of [['https',dualTls],['http',dual]]){
  const listener=group==='https'?dualTls[7]:dual[7].replace(' source-address-translation',
   ' persist replace-all-with { /Common/cookie { default yes } } source-address-translation');
  const setup=topology.slice(0,7);
  add(group,[...setup,listener]);
  add(group+'-combined',[...setup,listener,...dualUndo]);
  add(group+'-missing-http',[...setup,listener.replace('/Common/http { context all } ','')]);
  const custom=listener.replace('/Common/cookie',cookie);
  add(group+'-missing-profile',[...setup,custom]);
  for(const method of ['insert','rewrite','passive','hash']){
   add(group+'-'+method,[...setup,profile+method+' cookie-name ShopRoute',custom]);
  }
  add(group+'-flags',[...setup,profile+'insert cookie-name ShopRoute secure enabled httponly enabled',custom]);
  add(group+'-mirror',[...setup,profile+'insert cookie-name ShopRoute mirror enabled',custom]);
  add(group+'-hash-mirror',[...setup,profile+'hash cookie-name ShopRoute mirror enabled',custom]);
  add(group+'-fallback',[...setup,listener.replace(' source-address-translation',
   ' fallback-persistence /Common/source_addr source-address-translation')]);
 }
 const original=profile+'hash cookie-name ShopRoute hash-offset 1 hash-length 8';
 const edit='modify ltm persistence cookie '+cookie+' cookie-name ShopBackup hash-offset 2 hash-length 12';
 const inverse='modify ltm persistence cookie '+cookie+' cookie-name ShopRoute hash-offset 1 hash-length 8';
 add('profile',[original]);
 add('rename',[original,edit]);
 add('rename-restore',[original,edit,inverse]);
 add('rename-wrong',[original,edit,inverse.replace('hash-offset 1','hash-offset 3')]);
 return Object.freeze(rows);
}
