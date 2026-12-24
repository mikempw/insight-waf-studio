// Read only validated, paired RC.91 verify-merge receipts. No browser
// examples, synthesized outcomes, RC.88 receipts or TMSH trials are counted.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {lstatSync} from 'node:fs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {objectFamilies} from './rc91-module-coverage.mjs';
import {parts,profiles,readObservation} from './rc91-matrix.mjs';
import {pairs} from '../public/rc91-pair-templates.mjs';

const labels=new Map([
 ['ACCEPTED','accepted'],['MCPD_REJECTED','mcpdRejected'],['SYNTAX_REJECTED','syntaxRejected'],
 ['INPUT_REJECTED','inputRejected'],['MONITOR_WARNING','warnings'],['APM_LOG_WARNING','warnings'],
 ['INCONCLUSIVE','inconclusive']
]);
const tracked=new Map(Object.entries({
 LTM:'ltm',ASM:'asm',APM:'apm',AFM:'afm',DNS:'gtm',AVR:'avr',Analytics:'avr',SWG:'swg',
 CGNAT:'cgnat',PEM:'pem',FPS:'fps',DoS:'dos','URL database':'urldb','iRules LX':'ilx','SSLO provisioning':'sslo'
}));
const flags=profile=>new Set(profile.split(','));
const missing=(families,profile)=>[...new Set(families.map(f=>tracked.get(f)).filter(Boolean))]
 .filter(key=>!flags(profile).has(key)).sort();
export {missing as missingProvisionFlags};
const hash=x=>createHash('sha256').update(x).digest('hex');
const empty=()=>({planned:0,observed:0,pending:0,accepted:0,mcpdRejected:0,syntaxRejected:0,
 inputRejected:0,warnings:0,inconclusive:0,missingProvisionFlags:0});
const groups=()=>Object.fromEntries(profiles.map(profile=>[profile,empty()]));
function count(group,status,absent){
 group.planned++;
 if(status==='PENDING'){group.pending++;return}
 assert.ok(labels.has(status));
 group.observed++;group[labels.get(status)]++;
 if(absent.length)group.missingProvisionFlags++;
}
function observe(table,key,profile,status,absent){
 if(!Object.hasOwn(table,key))table[key]=groups();
 count(table[key][profile],status,absent);
}
function description(part,row){
 if(['variants','followup'].includes(part))return {kind:'renamedAndCorrected'};
 if(part==='constraints')return {kind:'moduleConstraint'};
 if(part==='transport'){
  const proto=row.index%2?'udp':'tcp';
  const shape=row.index<64?'linkedService':'listener';
  assert.equal(row.module.startsWith('listener/'),shape==='listener');
  assert.ok(row.module.endsWith('/'+proto));
  return {kind:shape+(proto==='tcp'?'Tcp':'Udp')};
 }
 if(Number.isInteger(part))return {kind:'archive'};
 if(part==='stacks'){
  const [key,broken]=row.module.split('/');
  return {kind:broken?'brokenLink':'linkedReference',key,broken:broken?.slice(8)};
 }
 const [first,second,third]=row.module.split('+');
 const key=first+'+'+second;
 const [pair,reference,control]=pairs[row.index];
 assert.equal(key,pair);
 if(part==='pairs'){
  assert.equal(third,undefined);
  return {kind:'pairReference',key};
 }
 assert.equal(part,'controls');
 assert.equal(third,control.length===3?'missing-tls':undefined);
 const edits=control.map((id,i)=>id===reference[i]?null:i).filter(i=>i!==null);
 assert.equal(edits.length,1);
 return {kind:third?'thirdObjectControl':'pairControl',key,altered:[first,second,'extra-tls'][edits[0]]};
}
function outcome(record,profile,i){
 if(!record)return 'PENDING';
 const status=record.reports[profile][i][1];
 assert.ok(labels.has(status));
 return status;
}
function statusFor(summary){
 if(summary.pendingParts.length)return 'PENDING';
 if(profiles.some(p=>summary.totals[p].inconclusive))return 'INCONCLUSIVE';
 return 'OBSERVED';
}
export async function matrixCoverage(){
 await prepareFull();
 const seen=new Set(),evidence=new Set(),pairDetails={},stackDetails={};
 const result={
  scope:'RC.91 paired verify-merge',version:'17.5.1.6',build:'0.0.25',profiles:profiles.slice(),
  validationOnly:true,runtimeVerified:false,rollbackVerified:false,deploymentEnabled:false,
  plannedDeclarations:0,observedDeclarations:0,pendingParts:[],partitions:{},totals:groups(),
  byStage:{},byObjectFamily:{},byCombination:{},pairDimensions:{},pairControls:{},linkedDimensions:{},brokenReferences:{},
  scopeNotes:[
   'Only recorded validation outcomes contribute to observed totals. Pending means no RC.91 receipt.',
   'Counts are per VE profile. Module and dimension totals overlap. Stage and explicit combination totals partition the observations.',
   'Pair dimensions are the chosen families. The pair control table counts the altered dimension or additional TLS object.',
   'Pair references are co-declarations. Third-object controls add a TLS profile with a missing parent. A failure there cannot establish pair incompatibility.',
   'Linked references use one LTM TLS service and five optional dimensions. GTM uses a static fallback. Each control breaks one link.',
   'Transport comparisons change the protocol on 32 linked services and 24 standalone listener profile sets. They check declarations only.',
   'Module labels come from top-level declarations. An APM pair may use an SWG URL filter. Missing provision flags are counted only for tracked explicit families.',
   'Validation may accept declarations for inactive modules. No traffic, licensing, failover, policy enforcement, provisioning transition or committed recovery is tested.'
  ]
 };
 for(const part of parts){
  const cases=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(cases,selectCases('rc88-full-apm-'+part));
  if(part==='transport'){
   for(let i=0;i<cases.length;i+=2){
    const tcp=cases[i].text,udp=cases[i+1].text;
    assert.equal(tcp.split(':443 ip-protocol tcp ').length,2);
    assert.equal(tcp.replace(':443 ip-protocol tcp ',':443 ip-protocol udp '),udp);
   }
  }
  const file='test/rc91-ve-matrix-'+part+'.json';
  const st=lstatSync(file,{throwIfNoEntry:false});
  let record=null;
  if(st){
   assert.ok(st.isFile()&&st.size>0,'Invalid matrix receipt');
   record=await readObservation(part);
   assert.equal(record.part,part);
   assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
   assert.equal(record.inputs,hash(JSON.stringify(cases.map(r=>r.sha256))));
   assert.ok(!evidence.has(record.evidence),'Repeated receipt');
   evidence.add(record.evidence);
  }else result.pendingParts.push(part);
  result.plannedDeclarations+=cases.length;
  if(record)result.observedDeclarations+=cases.length;
  result.partitions[part]={planned:cases.length,observed:record?cases.length:0,finished:record?.finished??null};
  for(const [ordinal,row] of cases.entries()){
   assert.ok(!seen.has(row.sha256),'Duplicate declaration');
   assert.equal(hash(row.text),row.sha256);
   seen.add(row.sha256);
   const combination=objectFamilies(row.text),families=combination.split(' + ');
   const meta=description(part,row);
   const detail={combination,...(meta.broken?{broken:meta.broken}:{}),...(meta.altered?{altered:meta.altered}:{}),outcomes:{}};
   if(meta.key){
    const table=part==='stacks'?stackDetails:pairDetails;
    const key=meta.key;
    table[key]??={};
    assert.ok(!Object.hasOwn(table[key],meta.kind));
    table[key][meta.kind]=detail;
   }
   for(const [p,profile] of profiles.entries()){
    const status=outcome(record,p,ordinal),absent=missing(families,profile);
    detail.outcomes[profile]={status,missingFlags:absent};
    count(result.totals[profile],status,absent);
    observe(result.byStage,meta.kind,profile,status,absent);
    observe(result.byCombination,combination,profile,status,absent);
    for(const f of families)observe(result.byObjectFamily,f,profile,status,missing([f],profile));
    if(part==='pairs'||part==='controls'){
     for(const dimension of meta.key.split('+'))observe(result.pairDimensions,dimension,profile,status,absent);
    }
    if(meta.altered)observe(result.pairControls,meta.altered,profile,status,absent);
    if(part==='stacks'){
     for(const dimension of meta.key.split('+'))observe(result.linkedDimensions,dimension,profile,status,absent);
     if(meta.broken)observe(result.brokenReferences,meta.broken,profile,status,absent);
    }
   }
  }
 }
 const pairRows=Object.values(pairDetails),stackRows=Object.values(stackDetails);
 assert.equal(pairRows.length,153);
 assert.ok(pairRows.every(r=>r.pairReference&&!!r.pairControl!==!!r.thirdObjectControl));
 assert.equal(stackRows.length,32);
 assert.ok(stackRows.every(r=>r.linkedReference&&r.brokenLink));
 const observed=table=>Object.values(table).filter(entries=>Object.values(entries).every(r=>
  profiles.every(p=>r.outcomes[p].status!=='PENDING'))).length;
 result.pairSets={planned:pairRows.length,bothStagesObserved:observed(pairDetails)};
 result.stackSets={planned:stackRows.length,bothStagesObserved:observed(stackDetails)};
 result.status=statusFor(result);
 return {...result,pairDetails,stackDetails};
}

if(import.meta.main){
 const details=process.argv.length===3&&process.argv[2]==='--details';
 assert.ok(details||process.argv.length===2,'Usage: node scripts/rc91-matrix-coverage.mjs [--details]');
 const {pairDetails,stackDetails,...report}=await matrixCoverage();
 console.log(JSON.stringify(details?{...report,pairDetails,stackDetails}:report,null,2));
 if(report.status!=='OBSERVED')process.exitCode=1;
}
