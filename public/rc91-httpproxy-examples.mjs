// The resolver is empty. These are configuration comparisons only.
import {httpoptionsExamples} from './rc91-httpoptions-examples.mjs';
import {httpchainsExamples} from './rc91-httpchains-examples.mjs';

export function httpproxyExamples(){
 const rows=[];
 for(const source of [...httpoptionsExamples(),...httpchainsExamples()]){
  if(!source.id.endsWith('-explicit'))continue;
  const name='/Common/stick91_resolver';
  const resolver='net dns-resolver '+name+' { }\n';
  const linked=source.text.replace('proxy-type explicit','proxy-type explicit explicit-proxy { dns-resolver '+name+' }');
  for(const [key,label,text] of [
   ['linked','Define and attach the resolver',resolver+linked],
   ['absent','Reference a missing resolver',linked],
   ['unused','Create the resolver without attaching it',resolver+source.text]
  ]){
   rows.push(Object.freeze({...source,id:source.id+'-'+key,key,label,text}));
  }
 }
 return Object.freeze(rows);
}
