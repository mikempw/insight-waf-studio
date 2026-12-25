// Removing SSLO compares two independently recorded declarations. It
// cannot establish that provisioning is already nominal on a target.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {componentFor} from '../public/rc91-component.mjs';
import {buildTriple} from '../public/rc91-triple-builder.mjs';
import {buildPair} from '../public/rc91-pair-builder.mjs';
import {pairs} from '../public/rc91-pair-templates.mjs';
import {recordedMerge,modeledBaseline} from '../public/merge-generator.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {coverageParts} from './rc91-triple-coverage.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const provision='sys provision sslo { level nominal }\n';
const parts=['triples',...coverageParts];
const pairIndex=new Map(pairs.map(([key],index)=>[key,index]));

function* examples(){
 let index=0;
 for(const part of parts){
  const rows=selectCases('rc88-full-asm-'+part);
  for(let i=0;i<rows.length;i+=2,index++){
   const triple=buildTriple({index});
   const names=triple.key.split('+');
   if(!names.includes('sslo'))continue;
   const [first,second]=names.filter(n=>n!=='sslo');
   const pair=buildPair({first,second});
   yield {index,part,i,triple,pair,j:pairIndex.get(pair.key),
    tripleControl:buildTriple({index,variant:'control'}).proposal,
    pairControl:buildPair({first,second,variant:'controls'}).proposal};
  }
 }
 assert.equal(index,816);
}

test('only the exact three-family SSLO examples offer their separate standard pairs',async()=>{
 await prepareFull();
 const originals=new Set(),reduced=new Set(),reordered=[];
 for(const {index,triple,pair,tripleControl,pairControl} of examples()){
  const text=triple.proposal;
  assert.equal(text.split(provision).length,2);
  const component=await componentFor(text);
  assert.ok(component&&Object.isFrozen(component),triple.key);
  const changedOrder=text.replace(provision,'')!==pair.proposal;
  assert.deepEqual(component,{
   pair:hash(text),text:pair.proposal,accepted:true,controlRejected:true,triple:true,reordered:changedOrder
  });
  assert.doesNotMatch(component.text,/sslo|provision/i);
  if(changedOrder)reordered.push([index,triple.key,pair.key]);
  originals.add(text);
  reduced.add(component.text);
  for(const edit of [tripleControl,pairControl,pair.proposal,text.trimEnd(),text.replaceAll('\n','\r\n'),
   text.replace('nominal','none'),text+provision,text+'# customer edit\n',' '+text,
   text.replace('/Common/','/Tenant/')]){
   if(edit!==text)assert.equal(await componentFor(edit),null,triple.key);
  }
 }
 assert.equal(originals.size,136);
 assert.equal(reduced.size,136);
 assert.deepEqual(reordered,[[36,'asm+ltm+sslo','ltm+asm']]);
 for(const edit of [null,undefined,{},new String(provision),provision,''])
  assert.equal(await componentFor(edit),null);
});

async function observation(part){
 const receipt=await readObservation(part);
 const rows=selectCases('rc88-full-asm-'+part);
 assert.equal(receipt.part,part);
 assert.equal(receipt.status,'HOLD');
 assert.equal(receipt.validationOnly,true);
 assert.equal(receipt.unchanged,true);
 assert.equal(receipt.deploymentEnabled,false);
 assert.deepEqual(receipt.profiles.map(r=>r.modules),profiles);
 assert.equal(receipt.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
 return {receipt,rows};
}

test('each original, reduction and negative control binds to its own paired observation and strict report',async()=>{
 await prepareFull();
 const data={};
 for(const part of [...parts,'pairs','controls'])data[part]=await observation(part);
 const {inspect,target}=editInspector(false,'merge');
 assert.deepEqual(profiles,['asm,ltm','apm,ltm']);
 for(const [p,modules] of profiles.entries()){
  const base=modeledBaseline(modules);
  const refs=new Set();
  async function verify(part,index,text,negative){
   const {receipt,rows}=data[part];
   const tag=part+'/'+index+'/'+modules;
   assert.equal(rows[index].text,text,tag);
   const [bucket,status,...codes]=receipt.reports[p][index];
   assert.equal(bucket,negative?1:0,tag);
   if(negative)assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED'].includes(status),tag);
   else assert.equal(status,'ACCEPTED',tag);
   const tx=await inspect(base,text);
   const result=await recordedMerge(base,text,modules,target,tx);
   assert.ok(result?.match&&!result.eligible,tag);
   const ref=result.record;
   assert.ok(ref.exact&&!ref.eligible&&!ref.conflict&&!ref.template,tag);
   assert.equal(ref.modules,modules);
   assert.equal(ref.proposalSha256,hash(text));
   assert.equal(ref.baselineSha256,hash(base));
   assert.equal(ref.native,status,tag);
   assert.deepEqual(ref.codes,codes,tag);
   assert.equal(ref.strict,tx.status);
   assert.equal(result.blocked,tx.change_report.decision==='BLOCK',tag);
   assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
   if(negative)assert.equal(tx.status,'FAIL',tag);
   refs.add(tag);
   return {status,tx};
  }
  const counts={pass:0,review:0,passBlocked:0,reviewNoBackend:0,tripleSyntax:0,pairSyntax:0};
  const categoryPairs=new Set(['ltm','irules','tls','net','sys','cm','auth','dos','apm'].map(f=>f+'+url-db'));
  const filterPairs=new Set(['ltm+apm',...['irules','tls','net','sys','cm','auth','dos','url-db'].map(f=>'apm+'+f)]);
  for(const {part,i,j,triple,pair,tripleControl,pairControl} of examples()){
   const {tx:full}=await verify(part,i,triple.proposal,false);
   assert.equal(full.status,'REVIEW');
   assert.equal(full.change_report.decision,'BLOCK');
   assert.ok(full.findings.some(f=>f.code==='FIRST_USE_RESIDUE'));
   const {status:badFull}=await verify(part,i+1,tripleControl,true);
   const {status:badPair}=await verify('controls',j,pairControl,true);
   if(badFull==='SYNTAX_REJECTED')counts.tripleSyntax++;
   if(badPair==='SYNTAX_REJECTED')counts.pairSyntax++;
   const {tx}=await verify('pairs',j,pair.proposal,false);
   const risks=tx.change_report.factors.map(f=>f.code);
   const emptyPool=pair.key.split('+').includes('ltm');
   assert.equal(risks.includes('NO_BACKEND'),emptyPool,pair.key);
   const category=modules==='apm,ltm'&&categoryPairs.has(pair.key);
   const filter=modules==='apm,ltm'&&filterPairs.has(pair.key);
   const filterPoints=tx.change_report.factors.filter(f=>f.code==='URL_FILTER_UNTESTED').map(f=>f.points);
   assert.deepEqual(filterPoints,filter?[80]:[],pair.key);
   if(filter)assert.equal(tx.status,pair.key==='apm+dos'?'REVIEW':'PASS',pair.key);
   const points=tx.change_report.factors.filter(f=>f.code==='URL_CATEGORY_UNTESTED').map(f=>f.points);
   assert.deepEqual(points,category?[80]:[],pair.key);
   if(category)assert.equal(tx.status,pair.key==='dos+url-db'?'REVIEW':'PASS',pair.key);
   if(tx.status==='PASS'){
    counts.pass++;
    const missingAsm=modules==='apm,ltm'&&/^asm policy /m.test(pair.proposal);
    if(emptyPool||category||filter||missingAsm)counts.passBlocked++;
    assert.equal(tx.change_report.decision,emptyPool||category||filter||missingAsm?'BLOCK':'READY_FOR_REVIEW');
    assert.deepEqual(risks,[...(filter?['URL_FILTER_UNTESTED']:[]),...(category?['URL_CATEGORY_UNTESTED']:[]),
     ...(emptyPool?['NO_BACKEND']:[]),...(missingAsm?['ASM_PROVISIONING']:[]),...(emptyPool?['UNTESTED']:[])]);
   }else{
    assert.equal(tx.status,'REVIEW');
    assert.equal(tx.change_report.decision,'BLOCK');
    assert.ok(risks.includes('ROLLBACK_BLOCKED'));
    counts.review++;
    if(emptyPool)counts.reviewNoBackend++;
   }
  }
  assert.equal(refs.size,136*4);
  assert.deepEqual(counts,p===0?
   {pass:45,review:91,passBlocked:9,reviewNoBackend:7,tripleSyntax:12,pairSyntax:13}:
   {pass:43,review:93,passBlocked:28,reviewNoBackend:7,tripleSyntax:12,pairSyntax:13});
 }
});
