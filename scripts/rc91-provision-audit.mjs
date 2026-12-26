// Candidate levels are a hypothesis derived from paired readback. No text
// from the review CSV, device or user ever enters the MCP request builder.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {reviewAudit} from './rc91-review-progress.mjs';
import {requests,verifyProvisionResult} from '../test/rc91-provision-check.mjs';
import {editInspector} from './rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {crossCheck,declaredFamilies,reviewCsv} from './rc91-review-readback.mjs';
import {createHash} from 'node:crypto';
const sha=s=>createHash('sha256').update(s).digest('hex');
export const profiles=['asm,ltm','apm,ltm'];
const owner=new Map([
 ['ltm profile analytics','avr'],['ltm lsn-pool','cgnat'],['pem policy','pem'],
 ['security firewall rule-list','afm'],['security firewall policy','afm'],
 ['security anti-fraud profile','fps'],['asm policy','asm'],
 // Both of these families were visible on ASM + LTM with AFM and DoS off.
 // Try the observed configuration, without inferring exclusive ownership.
 ['security dos profile','asm'],['security log profile','asm']
]);
export function candidates(row,slot){
 const {modules,hidden,unknown}=row.bothProfiles[slot];
 assert.equal(modules,profiles[slot]);
 assert.deepEqual(unknown,[]);
 const additions=new Set();
 for(const family of hidden){
  assert.ok(row.declared.includes(family));
  const module=family.startsWith('apm ')?'apm':family.startsWith('gtm ')?'gtm':owner.get(family);
  assert.ok(module&&!modules.split(',').includes(module),family);
  additions.add(module);
 }
 if(row.priorSettings.includes('sys provision sslo'))additions.add('sslo');
 return [...additions].sort();
}
export function mapCandidates(report){
 assert.equal(report.reviewed,1999);
 assert.equal(report.rows.length,1999);
 assert.equal(new Set(report.rows.map(r=>r.sha256)).size,1999);
 return profiles.map((profile,slot)=>{
  const groups=new Map([['',[]],...requests(profile).map(g=>[g.join('+'),[]])]);
  for(const row of report.rows){
   const key=candidates(row,slot).join('+');
   assert.ok(groups.has(key));
   groups.get(key).push(row.sha256);
  }
  for(const ids of groups.values())assert.ok(ids.length);
  return groups;
 });
}
export async function simulateCandidates(report,native){
 mapCandidates(report);
 const {inspect,worker}=editInspector(native,'merge');
 await prepareFull();
 const entries=new Map(),rows=[];
 for(const row of report.rows){
  const {part,index,sha256}=row;
  if(!entries.has(part))entries.set(part,selectCases('rc88-full-asm-'+part));
  const {text}=entries.get(part)[index];
  assert.equal(sha(text),sha256);
  assert.deepEqual(declaredFamilies(text),row.declared);
  const sides=[];
  for(const [i,profile] of profiles.entries()){
   const add=candidates(row,i);
   const group=add.join('+');
   if(text.includes('@EPHEMERAL@')){
    sides.push({group,status:'CREDENTIAL_REQUIRED'});continue;
   }
   const levels=profile.split(',').concat(add);
   // Never silently model an unsupported module as enabled. SSLO appears
   // as a provisioning change in the input and stays absent on entry.
   const base=modeledBaseline(levels.filter(m=>m!=='sslo').join(','));
   for(const name of levels)if(name!=='sslo')assert.ok(base.includes('sys provision '+name+' { level nominal }'));
   const tx=await inspect(base,text);
   const result={group,status:tx.status,baseline:sha(base),codes:[...new Set(tx.findings.map(f=>f.code))]};
   assert.equal(tx.change_report.sha256.proposal,sha256);
   if(tx.status==='PASS'){
    const undo=tx.generated_rollback;
    assert.ok(tx.rollback_gate.verified&&undo.matches_baseline&&undo.command_count>0);
    const supplied=await inspect(base,text,undo.script);
    assert.ok(supplied.status==='PASS'&&supplied.rollback_gate.verified&&supplied.manual_rollback.matches_baseline);
    const truncated=undo.script.trimEnd().split('\n').slice(1).join('\n');
    const fault=await inspect(base,text,truncated);
    assert.equal(fault.rollback_gate.verified,false);
    assert.notEqual(fault.status,'PASS');
    result.inverse=sha(undo.script);
   }
   sides.push(result);
  }
  rows.push({sha256,sides});
 }
 const counts=profiles.map((_,i)=>Object.fromEntries(Object.entries(Object.groupBy(rows,r=>r.sides[i].status)).map(([k,v])=>[k,v.length])));
 return {worker,synthetic:true,native,rows,counts,rollbackVerified:false,deploymentEnabled:false};
}

function tally(values){
 return Object.fromEntries(Object.entries(Object.groupBy(values,v=>v)).map(([k,v])=>[k,v.length]));
}
export function recordedModuleChecks(){
 const raw=readFileSync(new URL('../test/rc91-ve-provision-check.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'2933866cbf4949651dad714c13bb5da48db0bd83b3e991bf4b879f558f893f80');
 return verifyProvisionResult(JSON.parse(raw));
}
export function recordedCapacity(){
 const raw=readFileSync(new URL('../test/rc91-ve-capacity-check.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'861b314afbc2bffd884ac8d48ac10de9698f4fbda060676504aafc71e0f3afab');
 const result=verifyProvisionResult(JSON.parse(raw),true);
 const first=recordedModuleChecks();
 assert.deepEqual(result.checkpoint,first.checkpoint);
 assert.ok(result.started>first.finished);
 return result;
}
export async function moduleAudit(report,native=false){
 const receipt=recordedModuleChecks();
 const followup=recordedCapacity();
 const sim=await simulateCandidates(report,native);
 const devices=receipt.reports.map(({modules,words,rows},i)=>({
  modules,licenseKeywords:words,forward:tally(rows.filter(r=>r[1]==='nominal').map(r=>r[2])),
  noneControls:tally(rows.filter(r=>r[1]==='none').map(r=>r[2])),modeled:sim.counts[i]
 }));
 const checks=receipt.reports.map(p=>new Map(p.rows.filter(r=>r[1]==='nominal').map(([id,,outcome])=>[id,outcome])));
 const rows=sim.rows.map(({sha256,sides},n)=>{
  const followups=[];
  if(checks[1].get(sides[1].group)==='01071008:3'){
   assert.ok(!report.rows[n].declared.some(name=>name.startsWith('apm ')));
   for(const [slot,side] of sides.entries()){
    const entries=followup.reports[slot].rows.filter(([key])=>key===side.group);
    assert.equal(entries.length,slot?4:2);
    assert.equal(entries[0][2],checks[slot].get(side.group));
    followups.push(...entries.map(([,mode,result])=>profiles[slot].slice(0,3)+' '+mode.replaceAll('-',' ')+' '+result));
   }
  }
  const bothPass=sides.every(s=>s.status==='PASS');
  if(bothPass)assert.equal(sides[0].inverse,sides[1].inverse);
  return {sha256,bothPass,followups,sides:sides.map((s,i)=>{
   const provisioning=s.group?checks[i].get(s.group):'NO_REQUEST';
   assert.ok(provisioning);
   return {...s,provisioning};
  })};
 });
 // Count each file once even where the two profiles need different levels.
 const byAddition=Object.groupBy(rows,r=>[...new Set(r.sides.flatMap(s=>s.group.split('+')).filter(Boolean))].sort().join('+')||'none');
 const combinations=Object.entries(byAddition).map(([additions,group])=>({
  additions,inputs:group.length,modeledBoth:group.filter(r=>r.bothPass).length,
  modeledBothWithCleanModuleChecks:group.filter(r=>r.bothPass&&r.sides.every(
   s=>s.provisioning==='NO_REQUEST'||s.provisioning==='VALIDATED_DISCARDED')).length
 })).sort((a,b)=>b.modeledBothWithCleanModuleChecks-a.modeledBothWithCleanModuleChecks||
   b.inputs-a.inputs||a.additions.localeCompare(b.additions,'en'));
 return {status:'HOLD',source:'recorded',observedAt:receipt.finished,devices,worker:sim.worker,
  native,syntheticBaselines:true,modeledBoth:rows.filter(r=>r.bothPass).length,
  combinations,reviewed:rows.length,closed:0,committedTrials:0,provisioned:false,licenseVerified:false,
  rollbackVerified:false,deploymentEnabled:false,rows};
}
export function moduleCsv(audit,report,results){
 const base=reviewCsv(report,audit).trimEnd().split('\r\n');
 assert.equal(base.length,2000);
 assert.equal(results.rows.length,report.rows.length);
 const extras=[['ASM + LTM','APM + LTM'].flatMap(name=>['candidate additions','module dry run','synthetic result','synthetic findings','synthetic inverse SHA256'].map(k=>name+' '+k)).concat('Module retry by lab profile')];
 for(const [i,row] of results.rows.entries()){
  assert.equal(row.sha256,report.rows[i].sha256);
  extras.push(row.sides.flatMap(s=>[s.group||'None',s.provisioning,s.status,(s.codes??[]).join(' | '),s.inverse??'']).concat(row.followups.join(' | ')));
 }
 return base.map((line,i)=>line+','+extras[i].map(text=>{
  assert.match(text,/^(?:[a-zA-Z0-9][a-zA-Z0-9 +_:|]*)?$/);
  return '"'+text+'"';
 }).join(',')).join('\r\n')+'\r\n';
}
if(import.meta.main){
 const native=process.argv.includes('--native');
 const audit=await reviewAudit(native,true);
 const report=await crossCheck(audit,true,true);
 const results=await moduleAudit(report,native);
 if(process.argv.includes('--csv'))process.stdout.write(moduleCsv(audit,report,results));
 else{
  if(!process.argv.includes('--details'))delete results.rows;
  if(!process.argv.includes('--groups'))delete results.combinations;
  console.log(JSON.stringify(results,null,2));
 }
}
