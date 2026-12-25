// Offer only a reviewed standalone component or pair from a complete SSLO example.
// No replacement, parsing or reformatting of customer input is supported.
import {components} from './rc91-state-data.mjs';
import {pairs,templates} from './rc91-pair-templates.mjs';

const provision='sys provision sslo { level nominal }\n';
const known=new Map(pairs.filter(([key])=>key.split('+').includes('sslo')).map(([,ids])=>{
 const text=ids.map(id=>templates[id]).join('');
 return [text,text.replace(provision,'')];
}));

// Dropping provisioning changes the request. Require separate evidence
// for the complete smaller example on both profiles, including its control.
async function smallerPair(change){
 if(!change.includes(provision))return null;
 const {tripleOptions,buildTriple}=await import('./rc91-triple-builder.mjs');
 const {buildPair}=await import('./rc91-pair-builder.mjs');
 const {modeledBaseline}=await import('./merge-generator.mjs');
 const {matrixLookup}=await import('./rc88-full-lookup.mjs');
 const matches=tripleOptions(['sslo']).map(({index})=>buildTriple({index})).filter(t=>t.proposal===change);
 if(matches.length!==1)return null;
 const [{index,key}]=matches;
 const [first,second]=key.split('+').filter(k=>k!=='sslo');
 const text=buildPair({first,second}).proposal;
 const reordered=text!==change.replace(provision,'');
 if(reordered&&key!=='asm+ltm+sslo'||/provision|sslo/i.test(text))return null;
 const digest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
  new TextEncoder().encode(value))),b=>b.toString(16).padStart(2,'0')).join('');
 const hashes=await Promise.all([change,text,buildTriple({index,variant:'control'}).proposal,
  buildPair({first,second,variant:'controls'}).proposal].map(digest));
 for(const modules of ['asm,ltm','apm,ltm']){
  const baselineSha256=await digest(modeledBaseline(modules));
  for(const [i,proposalSha256] of hashes.entries()){
   const record=matrixLookup({version:'17.5.1.6',build:'0.0.25',modules,baselineSha256,proposalSha256});
   if(!record?.exact||record.template||record.decision!==(i<2?'ACCEPTED':'REJECTED')||
      (i===0&&(record.strict!=='REVIEW'||!record.warnings.includes('FIRST_USE_RESIDUE'))))return null;
  }
 }
 return Object.freeze({pair:hashes[0],text,accepted:true,controlRejected:true,triple:true,reordered});
}

export async function componentFor(change){
 try{
  if(typeof change!=='string')return null;
  if(!known.has(change))return await smallerPair(change);
  if(!Array.isArray(components)||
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
