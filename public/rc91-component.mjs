// Offer only a reviewed, standalone component from a complete SSLO pair.
// No replacement, parsing or reformatting of customer input is supported.
import {components} from './rc91-state-data.mjs';
import {pairs,templates} from './rc91-pair-templates.mjs';

const provision='sys provision sslo { level nominal }\n';
const known=new Map(pairs.filter(([key])=>key.split('+').includes('sslo')).map(([,ids])=>{
 const text=ids.map(id=>templates[id]).join('');
 return [text,text.replace(provision,'')];
}));

export async function componentFor(change){
 try{
  if(typeof change!=='string'||!known.has(change)||!Array.isArray(components)||
     components.length!==known.size||known.size!==17)return null;
  const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(change));
  const pair=Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
  const rows=components.filter(row=>row.pair===pair);
  if(rows.length!==1)return null;
  const {text,accepted,controlRejected}=rows[0];
  if(text!==known.get(change)||!text||/provision|sslo/i.test(text)||
     typeof accepted!=='boolean'||typeof controlRejected!=='boolean')return null;
  return Object.freeze({pair,text,accepted,controlRejected});
 }catch{return null}
}
