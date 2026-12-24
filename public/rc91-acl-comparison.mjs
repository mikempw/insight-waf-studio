// Comparisons between two fixed catalogs only. The paired TMSH observations
// remain distinct from the separate, validation-only configuration merges.
import {pairedAcl} from './rc91-acl.mjs';
import {aclVectors,aclControlVectors} from './rc91-acl-vectors.mjs';
import {aclMergeExamples} from './rc91-acl-merge.mjs';
import {modeledBaseline} from './merge-generator.mjs';
import {matrixLookup} from './rc88-full-lookup.mjs';
import extended from './rc91-extended-data.mjs';

const profiles=['asm,ltm','apm,ltm'];
const originals=new Map([...aclVectors(),...aclControlVectors()].map(({id,commands})=>[id,commands.join('\n')]));
const examples=aclMergeExamples();
const catalogPin='059e0285ac1f1c5cc43842f6ba7e78e8c6c296a817328a75006efa17e5b76f9c';
const receiptPin='ff447a25e70010cad783fdf41ccb11ffd2acae3daff55a588788a1d54fe891b6';
const targets=new Map([
 ['list-forward','literal-rule'],['list-late','literal-rule'],['list-missing','literal-rule'],
 ['policy-forward','literal-linked'],['policy-missing','literal-linked'],['literal-missing','literal-linked']
]);
for(const mode of ['enforced','staged']){
 for(const variant of ['forward','missing-policy','missing-list','missing-address'])
  targets.set(mode+'-'+variant,'literal-'+mode);
 targets.set('absent-'+mode,'direct-'+mode);
}

async function digest(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}

function explain(source,id){
 const notes=['Compare a separate configuration merge accepted by both lab VEs. This does not validate the TMSH batch or prove equivalent traffic behavior.'];
 if(source.startsWith('absent-')){
  notes.push('This example adds a new policy that accepts TCP from 192.0.2.17. Confirm the intended client and action before using it.');
 }else if(source.includes('-missing')){
  notes.push('This example replaces the missing reference. Check that it points to the intended object.');
 }
 if(originals.get(source).includes('address-lists add')){
  notes.push('The rule uses 192.0.2.17 directly and will not follow shared address list updates.');
 }
 if(source==='isolated-rule')notes.push('This rule accepts TCP without a source filter. Review its scope.');
 if(id.endsWith('-drop'))notes.push('The rule keeps the drop action.');
 if(id.endsWith('-decisive'))notes.push('The rule keeps the accept-decisively action.');
 if(id.includes('staged'))notes.push('The attachment remains staged.');
 if(id.includes('enforced'))notes.push('The attachment remains enforced.');
 notes.push('Verify AFM provisioning, rollback and traffic separately.');
 return notes.join(' ');
}

export async function aclMergeComparison(text,profile){
 try{
  if(!profiles.includes(profile))return null;
  const record=await pairedAcl(text);
  if(record?.phase!=='FORWARD'||record.transient||originals.get(record.id)!==text)return null;
  // Both address-list merge spellings were refused. A rule containing a
  // literal source is not an alternative for creating a standalone list.
  if(record.id==='isolated-address')return null;
  const id=targets.get(record.id)??record.id;
  const target=examples.find(row=>row.id===id);
  if(!target||extended.receipts.aclmerge!==receiptPin||extended.validationOnly!==true||
     extended.unchanged!==true||extended.deploymentEnabled!==false||
     await digest(JSON.stringify(examples))!==catalogPin)return null;
  const proposalSha256=await digest(target.text);
  // The matrix retains the original observation for repeated hashes. The
  // isolated rule is the one accepted repeat among these declarations.
  const repeat=id==='isolated-rule';
  const recordedAt=new Date(repeat?1798067598256:1798155162904).toISOString();
  if(!repeat){
   const [,first,second]=extended.lookup[proposalSha256];
   if(first===second)return null;
  }
  for(const modules of profiles){
   const baselineSha256=await digest(modeledBaseline(modules));
   const result=matrixLookup({modules,baselineSha256,proposalSha256,version:'17.5.1.6',build:'0.0.25'});
   if(!result?.exact||result.template||result.eligible||result.native!=='ACCEPTED'||result.codes.length||
      result.strict!=='REVIEW'||result.rollback||result.recordedAt!==recordedAt)return null;
   if(repeat&&(!result.latestCheck||result.latestCheck.codes.length||result.repeatCodes.length))return null;
  }
  return Object.freeze({id,text:target.text,advice:explain(record.id,id)});
 }catch{return null}
}
