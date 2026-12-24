// Offline only. Compare each unique proposal on both sampled profiles while
// retaining the original profile and restoration requirements of every case.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import snapshot from '../public/qualification-data.mjs';
import receipts from './rc46-recovery.json' with {type:'json'};
import sample from './rc88-repeat.json' with {type:'json'};
import access from './rc88-access-live.json' with {type:'json'};
import {singletons} from './rc46-platform.mjs';
import {moduleCriteria} from './rc88-module-criteria.mjs';
import {selectCases} from './ve-corpus.mjs';
import {groups} from './rc29-module-groups.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const profiles=['asm,ltm','apm,ltm'];
const batches=new Map([...singletons.keys()].map((text,i)=>
 [hash(text+'\n'),[['ntp','analytics','urldb','sslo'][i],sample.settings.report]]));
batches.set(hash(groups.filtering.inputs.swg+'\n'),['url-filter',access.reports[0]]);
const controls=new Map();
for(const [suite,index,label] of [['access',0,null],['apm-controls',6,'webtop'],
 ['apm-controls',8,'typed'],['apm-controls',9,'caption']]){
 const {text,sha256}=selectCases(suite)[index];
 assert.equal(hash(text),sha256);
 controls.set(sha256,'rc29-'+suite+' #'+index);
 if(label)batches.set(sha256,[label,access.reports[1]]);
}

function discard(sha256,modules){
 const [label,report]=batches.get(sha256)??[];
 if(report?.modules!==modules)return 'NO_RECORD';
 assert.ok(report.accepted.includes(label+'/forward'));
 const failure=report.rejected?.find(r=>r.label===label+'/combined');
 if(failure)return 'REJECTED_'+failure.code;
 assert.ok(report.accepted.includes(label+'/combined'));
 return 'VALIDATED_ONLY';
}

export async function moduleQueue(rows=snapshot.rows){
 const {version,build,cases,worker,repeatedAt}=await moduleCriteria(rows);
 const proposals=[];
 for(const [sha256,group] of Object.entries(Object.groupBy(cases,c=>c.sha256))){
  const {recorded,family}=group[0];
  for(const entry of group){
   assert.equal(entry.family,family);
   assert.deepEqual(entry.recorded.mergeProfiles,recorded.mergeProfiles);
   assert.deepEqual(entry.recorded.listings,recorded.listings);
  }
  const comparison=profiles.map(modules=>{
   const key=[version,build,modules,sha256].join('/');
   const matches=receipts.filter(([id])=>id===key);
   assert.ok(matches.length<=1);
   const [[,method,objects]=[]]=matches;
   const visibility=recorded.listings?.[modules]??'PLATFORM';
   const merge=recorded.mergeProfiles.includes(modules);
   const combined=discard(sha256,modules);
   let alternate=null;
   if(modules==='apm,ltm'&&controls.has(sha256)){
    const source=controls.get(sha256);
    const found=rows.filter(r=>r.version===version&&r.build===build&&r.modules===modules&&
     r.sources.some(s=>s[1]===source));
    assert.equal(found.length,1);
    const [row]=found;
    assert.deepEqual([merge,visibility,method,row.status,row.verdict,row.rollback],
     [true,'READABLE','live','ACCEPTED','PASS',1]);
    assert.deepEqual(row.nativeRecovery,{method,objects});
    alternate={source,objects,scope:'SEPARATE_PLAN_ONLY'};
   }
   if(method==='live'&&!alternate)assert.ok(recorded.template);
   return {modules,merge,visibility,combined,historicalMethod:method??null,alternate};
  });
  const originals=group.map(({source,modules,offline,required,recorded:r})=>{
   const next=r.template?'LDAP_BIND_AND_RESTORE':!r.listings?offline:
    comparison.every(c=>c.visibility==='HIDDEN')?'DIFFERENT_PROVISIONING':
    comparison.some(c=>c.alternate)?'SEPARATE_APM_PLAN':'FILTER_RESTORE_REQUIRED';
   return {source,modules,matchingMerge:r.matching,next,required,status:'HOLD'};
  });
  proposals.push({sha256,family,template:recorded.template,comparison,originals});
 }
 assert.equal(proposals.length,20);
 const totals=Object.fromEntries(Object.entries(Object.groupBy(proposals.flatMap(p=>p.originals),
  r=>r.next)).map(([k,v])=>[k,v.length]));
 return {version,build,worker,repeatedAt,status:'HOLD',freshDeviceEvidence:false,rollbackVerified:false,
  deploymentEnabled:false,reentryAuthorized:false,totals,proposals};
}
if(import.meta.main)console.log(JSON.stringify(await moduleQueue(),null,2));
