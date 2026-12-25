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

// On an imported baseline, the Rust parser identifies an unchanged setting.
// Bind the exact source and residual bytes before offering a separate replay.
export async function nominalOmission(base,change,result){
 try{
  if(typeof base!=='string'||!base||typeof change!=='string'||!change||!result?.sslo_omission)return null;
  const tx=structuredClone(result),r=tx.change_report,h=tx.sslo_omission;
  const blocked=g=>g.required===true&&g.verified===false&&g.status==='BLOCKED'&&g.source==='generated';
  if(tx.mode!=='merge'||tx.strict!==true||tx.target_version!=='17.5.1.6'||tx.native_verified!==false||
     (tx.applied!==undefined&&tx.applied!==false)||
     tx.status!=='REVIEW'||tx.forward_status!=='REVIEW'||tx.error||tx.network_objects!==0||
     tx.generated_rollback.status!=='NOT_RUN'||tx.manual_rollback.status!=='NOT_REQUESTED'||
     !blocked(tx.rollback_gate)||!blocked(r.rollback.gate)||r.rollback.generated!=='NOT_RUN'||
     r.rollback.manual!=='NOT_REQUESTED'||r.schema!=='bigip-offline/change-review-v1'||
     r.mode!==tx.mode||r.target!==tx.target_version||r.strict!==true||r.decision!=='BLOCK'||
     r.status!==tx.status||r.forward_status!==tx.forward_status||r.sha256.network!==null||
     r.sha256.rollback!==null||tx.findings.some(f=>f.code==='FIRST_USE_RESIDUE'||f.level==='FAIL')||
     !tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED')||
     !Array.isArray(tx.changes)||tx.changes.length<2||r.net_changes!==tx.changes.length-1)return null;
  const key='sys provision sslo';
  const matching=tx.changes.filter(c=>c.object===key);
  if(matching.length!==1||matching[0].action!=='unchanged'||matching[0].line!==h.line||
     tx.changes.some(c=>c.object!==key&&(c.action!=='create'||c.object.startsWith('sys provision ')))||
     !Number.isSafeInteger(h.line)||!Number.isSafeInteger(h.end_line)||
     h.line<1||h.end_line<h.line||h.end_line>change.length)return null;
  let start=0,end=0;
  for(let line=1;line<=h.end_line;line++){
   if(end>=change.length)return null;
   if(line===h.line)start=end;
   const newline=change.indexOf('\n',end);
   end=newline<0?change.length:newline+1;
  }
  if(!/^[ \t\r\n]*sys[ \t\r\n]+provision[ \t\r\n]+sslo[ \t\r\n]+\{[ \t\r\n]+level[ \t\r\n]+nominal[ \t\r\n]+\}[ \t\r\n]*$/.test(change.slice(start,end)))return null;
  const text=change.slice(0,start)+change.slice(end);
  if(!text.trim())return null;
  const digest=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
   new TextEncoder().encode(s))),b=>b.toString(16).padStart(2,'0')).join('');
  const [baseline,proposal,proposalSha256]=await Promise.all([base,change,text].map(digest));
  if(baseline!==r.sha256.baseline||proposal!==r.sha256.proposal||proposalSha256!==h.proposal_sha256)return null;
  return Object.freeze({text,proposalSha256});
 }catch{return null}
}
