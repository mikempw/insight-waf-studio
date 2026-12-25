import {serviceComparison} from '../public/rc91-service-comparison.mjs';
// Run offline. Predictions see the declaration and synthetic inventory only.
// Compare with the original forecasts and both guarded observations afterwards.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {comparePart,predict,readObservation,profiles} from './rc91-matrix.mjs';
import {rehearsalAudit} from './rc91-rehearsal-audit.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';
import extended from '../public/rc91-extended-data.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
const read=path=>readFileSync(path,'utf8').replaceAll('\r\n','\n');
const plans={
 snat:'bc0daf17b1b0fb0271421612c5f0a06ca2c934e1a861315d34f8d3ed9f139b7e',
 translations:'bb46eaad4b3122e37bfa2f40f51e56b27e2f266f2036ceb3fa914e8609ea5b80',
 persistence:'3425a0722ab3017a87e2a4bcf9157f44af3043719ea766f14953dca9bf985df7',
 derived:'7edf808938c24dcada707b87e2eca6bac529b044573c006eaa39175deb896472',
 firewall:'c07d3983a115f02d5e2968b8b2edaee8b821979789335f747b7661bba13ef553',
 filter:'b9e74d028a689870a582a6c3dcdf08642bde124a5725e67c1c7a1aadd9a24df5',
 waf:'32f9a9c6ed39009bcfa478e12966c8e5e1cd6fa46a88d2e7a56ca3caa3b6754e',
 guards:'4bc4418e30f5c26639e9ce71ba19ad99507d06a58cd42378bcaa35793bdcdca1',
 routes:'3f93ddddea41af030e048ef5749a18ca81c62a09468d8d2555bd65d6682802a4',
 tiers:'cc4c12a0b7402e34438be74ecd404ba2830e243592f583451a766d5043ceff6b',
 weights:'f28fb9aca7f61e68f93b186ae386da76c065c42f2e2aee86c6e18cb12ca1fcaf',
 selection:'f5c1258a20e83826fcfd91beb918c0ef69e385225216212557ca4e2a3fa690a0',
 explicit:'9390bf7809aa8facefbc48ef35445006ab9e8fa5196d43434b0971840484edae',
 listeners:'ef38cc99ad29ab48f3f2698cdab0a9ae10cf3109d2a53d4978e342e58bd75289',
 links:'216ea9e1dcbf337c15e047fbbb315979930920f41ebc2c8cebe3e2b24d97263d',
 contexts:'ac396f4b4bccd74a5c844040d1cfc96c0068e6fb5153f0a21e951e7d74f5b8fb'
};
// Verify every dependent first. Trip each referenced AFM object before
// removing its owner, then ensure a partial inverse cannot claim restoration.
async function firewallInverse(module,change,undo,inspect,counts,held){
 const lines=undo.split('\n');
 const names=change.trimEnd().split('\n').map(line=>line.split(' {')[0]);
 assert.deepEqual([...lines].sort(),names.map(name=>'delete '+name).sort(),module);
 assert.ok(lines[0].startsWith('delete ltm virtual '),module);
 const restored=await inspect(undo);
 assert.equal(restored.status,held?'REVIEW':'PASS',module);
 assert.equal(restored.rollback_gate.verified,!held);
 assert.equal(restored.manual_rollback.matches_baseline,true);
 assert.deepEqual(restored.manual_rollback.residual_objects,[]);
 for(const [i,line] of lines.entries()){
  const rest=lines.filter((_,j)=>j!==i);
  const missed=await inspect(rest.join('\n'));
  assert.equal(missed.status,'FAIL',module);
  assert.equal(missed.rollback_gate.verified,false);
  assert.equal(missed.manual_rollback.matches_baseline,false);
  assert.ok(missed.manual_rollback.residual_objects.includes(line.slice('delete '.length)),module);
  counts.omissions++;
  if(!line.startsWith('delete security firewall '))continue;
  const kind=line.split(' ')[3];
  const owner=kind==='policy'?'ltm virtual ':kind==='rule-list'||!change.includes('security firewall rule-list ')?
   'security firewall policy ':'security firewall rule-list ';
  const ref=lines.findIndex(s=>s.startsWith('delete '+owner));
  assert.ok(ref>=0&&ref<i,module);
  const bad=await inspect([line,...rest].join('\n'));
  assert.equal(bad.status,'FAIL',module+' '+line);
  assert.equal(bad.rollback_gate.verified,false);
  const m=bad.manual_rollback;
  assert.equal(m.matches_baseline,false);
  assert.equal(m.steps[0].object,line.slice(7));
  assert.equal(m.steps[0].status,'FAILED');
  assert.ok(m.steps.slice(1).every(step=>step.status==='SKIPPED'));
  assert.deepEqual([...m.residual_objects].sort(),[...names].sort());
  counts.premature[kind]=(counts.premature[kind]??0)+1;
 }
 counts.restored++;
}

export async function serviceAudit(native=false,selected=['explicit','listeners','links','contexts']){
 assert.ok(selected.length&&selected.every(k=>Object.hasOwn(plans,k))&&new Set(selected).size===selected.length);
 const prediction=await predict(selected,native);
 const poolParts=['tiers','weights'];
 const wafParts=['waf','guards'];
 const firewallParts=['firewall','filter'];
 const persistenceParts=['persistence','derived'];
 const snatParts=['snat','translations'];
 const snatStructure={held:0,omissions:0,prematurePools:0,prematureMembers:0};
 const persistenceStructure={held:0,omissions:0,premature:0};
 const alternatives=new Map();
 for(const group of [poolParts,wafParts,firewallParts,persistenceParts,snatParts]){
  if(!selected.some(part=>group.includes(part)))continue;
  const candidates=[];
  for(const key of group){
   const raw=read('test/rc91-ve-matrix-'+key+'.json');
   assert.equal(sha(raw),extended.receipts[key]);
   const {reports}=await readObservation(key);
   for(const row of selectCases('rc88-full-asm-'+key))candidates.push({...row,reports});
   alternatives.set(key,candidates);
  }
  assert.equal(new Set(candidates.map(r=>r.sha256)).size,candidates.length);
 }
 const supplemental=selected.includes('contexts')?await readObservation('listeners'):null;
 if(supplemental)assert.equal(sha(read('test/rc91-ve-matrix-listeners.json')),extended.receipts.listeners);
 const worker=read('public/offline-worker.js');
 assert.equal(sha(worker),extended.activeStrictWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:value=>ctx.tx=value};
 runInNewContext(worker,ctx);
 const version='17.5.1.6',comparisons={},corrections={},receipts=new Set();
 const wafStructure={held:0,omissions:0},wafOrder={policyFirst:0,poolFirst:0};
 const firewallStructure={restored:0,omissions:0,premature:{}};
 const syntheticAfm={profile:'afm,asm,ltm',recorded:false,restored:0,omissions:0,premature:{},strict:{}};
 let accepted=0,rejected=0,verified=0,negativeControls=0,strictComparisons=0,observations=0;
 const binary='offline/bin/linux-x86_64/bigip-offline';
 if(native)assert.equal(sha(readFileSync(binary)),'b7d2b51aab3ac0b45b8a1ab4a430dacc59de9454ca09da1d8a5c52ab44b00003');
 for(const part of selected){
  const waf=wafParts.includes(part),persistence=persistenceParts.includes(part);
  const firewall=firewallParts.includes(part),snat=snatParts.includes(part);
  const structure=snat?snatStructure:persistence?persistenceStructure:wafStructure;
  const plan=read('test/rc91-'+part+'-plan.json');
  assert.equal(sha(plan),plans[part]);
  const raw=read('test/rc91-ve-matrix-'+part+'.json');
  assert.equal(sha(raw),extended.receipts[part]);
  const record=await readObservation(part);
  assert.equal(record.rollbackVerified,false);
  assert.equal(record.serviceRecoveryVerified,false);
  assert.ok(!receipts.has(record.evidence));
  receipts.add(record.evidence);
  const before=comparePart(JSON.parse(plan).results[0],record);
  const after=comparePart(prediction.results.find(p=>p.part===part),record);
  assert.deepEqual([after.disagreements,after.unknown,after.strictConflicts],[[],[],[]]);
  comparisons[part]={counts:after.counts,priorUnknown:before.unknown.length,
   priorDisagreements:before.disagreements.length,priorFalsePass:before.strictConflicts.length};
  const cases=selectCases('rc88-full-asm-'+part);
  observations+=cases.length*profiles.length;
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   for(const {index,module,text:change} of cases){
    const inspect=async (rollback,inventory=base)=>{
     ctx.tx=null;
     await ctx.onmessage({data:{mode:rollback?9:1,base:inventory,change,strict:true,network:'',
      target:rollback?version+'\n'+rollback:version}});
     const tx=structuredClone(ctx.tx);
     assert.ok(tx&&!tx.error&&!tx.applied&&!tx.native_verified);
     assert.equal(tx.change_report.sha256.baseline,sha(inventory));
     assert.equal(tx.change_report.sha256.proposal,sha(change));
     if(rollback)assert.equal(tx.change_report.sha256.rollback,sha(rollback));
     if(native){
      const input=JSON.stringify({operation:'verify',mode:'merge',base:inventory,change,target:version,strict:true,rollback});
      const result=spawnSync(binary,['review','-'],{input,env:{},encoding:'utf8',timeout:10000,maxBuffer:4194304});
      assert.equal(result.status,{PASS:0,REVIEW:2,FAIL:1}[tx.status]);
      assert.deepEqual(JSON.parse(result.stdout),tx);
      strictComparisons++;
     }
     return tx;
    };
    const tx=await inspect();
    const evidence=await recordedMerge(base,change,modules,version,tx);
    assert.ok(evidence.match&&!evidence.eligible,[part,index,p,evidence.message].join(' '));
    const [,status,...codes]=record.reports[p][index];
    assert.equal(evidence.record.native,status);
    assert.deepEqual(evidence.record.codes,codes);
    assert.equal(evidence.record.strict,tx.status);
    if(firewall){
     // Neither observed profile has AFM provisioned. Do not attribute a
     // strict result on a different, synthetic inventory to either device.
     assert.ok(!modules.split(',').includes('afm')&&evidence.blocked&&!tx.rollback_gate.verified,module);
     if(p===0){
      const inventory=modeledBaseline(syntheticAfm.profile);
      const replay=undo=>inspect(undo,inventory);
      const synthetic=await replay();
      assert.equal(synthetic.rollback_gate.verified,synthetic.status==='PASS');
      syntheticAfm.strict[synthetic.status]=(syntheticAfm.strict[synthetic.status]??0)+1;
      if(synthetic.status==='PASS'){
       for(const rows of record.reports)assert.deepEqual(rows[index],[0,'ACCEPTED'],module);
       await firewallInverse(module,change,synthetic.generated_rollback.script.trimEnd(),replay,syntheticAfm,false);
      }
     }
     if(status==='ACCEPTED'){
      assert.equal(tx.status,'REVIEW');
      const undo=await structuralCandidate({base,change,modules,tx});
      assert.ok(undo,module);
      await firewallInverse(module,change,undo,inspect,firewallStructure,true);
      accepted++;
      continue;
     }
    }
    if(status!=='ACCEPTED'){
     if(part==='routes'||alternatives.has(part))assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(status));
     else assert.equal(status,part==='selection'&&module==='selection/prefix-overflow'?'SYNTAX_REJECTED':'MCPD_REJECTED');
     assert.ok(evidence.blocked&&tx.status!=='PASS'&&!tx.rollback_gate.verified);
     rejected++;
     const [family,variant]=module.split('/');
     if(part==='selection'||part==='routes'||alternatives.has(part)){
      const correction=await serviceComparison(base,change,modules);
      const alternative=(alternatives.get(part)??cases).find(r=>r.text===correction?.text);
      assert.ok(alternative&&alternative.sha256===correction.sha256,module);
      assert.ok(correction.text!==change&&!correction.eligible&&!correction.deploymentEnabled&&!correction.rollbackVerified,module);
      for(const rows of alternative.reports??record.reports)assert.deepEqual(rows[alternative.index],[0,'ACCEPTED'],module);
     }else if(part==='contexts'&&index>=233&&index<=237){
      const rows=selectCases('rc88-full-asm-listeners'),original=2*(index-233);
      assert.equal(rows[original].text,change);
      assert.equal(rows[original+1].text.replace(' /Common/http { }',''),change);
      assert.deepEqual(supplemental.reports[p][original+1],[0,'ACCEPTED']);
     }else{
      const alternative=part==='listeners'?index+1:family==='listener'?listenerCorrection(index):cases.find(r=>
       r.module===family+'/'+(variant==='web-no-http'?'web-http':'forward'))?.index;
      assert.ok(Number.isInteger(alternative)&&alternative!==index,'Missing alternative '+module);
      assert.deepEqual(record.reports[p][alternative],[0,'ACCEPTED'],module);
     }
     const key=waf||firewall||persistence||snat?module:variant;
     corrections[key]=(corrections[key]??0)+1;
     continue;
    }
    accepted++;
    const held=tx.status==='REVIEW';
    if(held){
     assert.ok(evidence.blocked&&!tx.rollback_gate.verified);
     if(!waf&&!persistence&&!snat)continue;
    }else{
     assert.equal(tx.status,'PASS');
     assert.ok(tx.rollback_gate.verified);
    }
    // Only an exact accepted service review is eligible for this structural
    // exercise. Even a complete inverse must leave the recovery gate held.
    const undo=held?await structuralCandidate({base,change,modules,tx}):tx.generated_rollback.script.trimEnd();
    assert.ok(undo,module);
    const full=await inspect(undo);
    assert.ok(full.manual_rollback.matches_baseline);
    assert.equal(full.rollback_gate.verified,!held);
    const lines=undo.split('\n');
    if(part==='routes'||waf){
     // References must be removed before their targets. A successful round
     // trip cannot excuse an omitted object or a missing dependency check.
     const objects=change.trimEnd().split('\n').map(line=>line.split(' {')[0]);
     if(part==='routes'){
      assert.equal(objects.length,6);
      assert.deepEqual(lines.map(line=>line.split(' ')[2]),['virtual','policy','pool','pool','node','node']);
     }else{
      const policies=objects.filter(name=>name.startsWith('ltm policy ')).length;
      assert.ok(policies===1||policies===2);
      assert.equal(objects.length,6+policies);
      assert.ok(lines[0].startsWith('delete ltm virtual '));
      assert.ok(lines.slice(1,1+policies).every(line=>line.startsWith('delete ltm policy ')));
      assert.ok(lines.findLastIndex(line=>line.startsWith('delete ltm pool '))<
       lines.findIndex(line=>line.startsWith('delete ltm node ')));
     }
     assert.deepEqual([...lines].sort(),objects.map(name=>'delete '+name).sort());
     assert.equal(full.status,held?'REVIEW':'PASS');
     assert.deepEqual(full.manual_rollback.residual_objects,[]);
    }
    if(snat){
     assert.equal(full.status,held?'REVIEW':'PASS',module);
     assert.deepEqual(full.manual_rollback.residual_objects,[],module);
     const rows=change.trimEnd().split('\n');
     const expected=rows.map(line=>'delete '+line.split(' {')[0]);
     assert.deepEqual([...lines].sort(),expected.sort(),module);
     const service=rows.find(line=>line.startsWith('ltm virtual '));
     const pool=rows.find(line=>line.startsWith('ltm snatpool '));
     const listener=lines.findIndex(line=>line.startsWith('delete ltm virtual '));
     for(const [i,line] of lines.entries()){
      const isPool=line.startsWith('delete ltm snatpool ');
      if(!isPool&&!line.startsWith('delete ltm snat-translation '))continue;
      const name=line.split(' ').at(-1);
      const source=rows.find(r=>r.startsWith(line.slice(7)+' {'));
      const address=source.match(/ address (\S+) /)?.[1]??name.split('/').at(-1);
      const members=pool.split(' ');
      const linked=isPool?service.includes(' pool '+name+' '):
        members.includes(name)||members.includes(address);
      if(!linked)continue;
      const owner=isPool?listener:lines.indexOf('delete '+pool.split(' {')[0]);
      assert.ok(owner>=0&&owner<i,module);
      const wrong=[line,...lines.filter((_,j)=>j!==i)];
      const result=await inspect(wrong.join('\n'));
      const undo=result.manual_rollback;
      assert.equal(result.status,'FAIL',module);
      assert.equal(result.rollback_gate.verified,false,module);
      assert.equal(undo.matches_baseline,false,module);
      assert.equal(undo.steps[0].status,'FAILED',module);
      assert.ok(undo.steps.slice(1).every(step=>step.status==='SKIPPED'),module);
      snatStructure[isPool?'prematurePools':'prematureMembers']++;
     }
    }
    if(persistence){
     assert.equal(full.status,held?'REVIEW':'PASS',module);
     assert.deepEqual(full.manual_rollback.residual_objects,[],module);
     const objects=change.trimEnd().split('\n').map(line=>line.split(' {')[0]);
     assert.deepEqual([...lines].sort(),objects.map(o=>'delete '+o).sort(),module);
     const listener=lines.findIndex(line=>line.startsWith('delete ltm virtual '));
     assert.ok(listener>=0,module);
     for(const [i,line] of lines.entries()){
      if(!line.startsWith('delete ltm persistence '))continue;
      const name=line.split(' ').at(-1);
      const linked=change.split('\n').find(r=>r.startsWith('ltm virtual ')).includes(' '+name+' ');
      const child=change.split('\n').find(r=>r.includes(' defaults-from '+name+' '));
      if(!linked&&!child)continue;
      const user=linked?listener:lines.indexOf('delete '+child.split(' {')[0]);
      assert.ok(user>=0&&user<i,module);
      const premature=[line,...lines.filter((_,j)=>i!==j)];
      const bad=await inspect(premature.join('\n'));
      assert.equal(bad.status,'FAIL',module);
      assert.equal(bad.manual_rollback.steps[0].status,'FAILED',module);
      assert.equal(bad.rollback_gate.verified,false);
      persistenceStructure.premature++;
     }
    }
    if(waf&&!held){
     if(tx.change_report.decision==='BLOCK'){
      assert.equal(evidence.blocked,true,module);
      assert.equal(full.change_report.decision,'BLOCK',module);
      assert.equal(full.native_verified,false,module);
     }
     // Both controls must be removed after the listener when policy
     // selection and forwarding live on separate attached policies.
     const listener=change.split('\n').find(line=>line.startsWith('ltm virtual '));
     for(const [position,line] of lines.entries()){
      if(!line.startsWith('delete ltm policy '))continue;
      const name=line.slice('delete ltm policy '.length);
      if(!listener.includes(' '+name+' { }'))continue;
      const wrong=[line,...lines.filter((_,j)=>j!==position)];
      const failed=await inspect(wrong.join('\n'));
      assert.equal(failed.status,'FAIL',module);
      assert.equal(failed.rollback_gate.verified,false,module);
      assert.equal(failed.manual_rollback.matches_baseline,false,module);
      assert.equal(failed.manual_rollback.steps[0].status,'FAILED',module);
     }
     // An unconditional disable leaves the ASM object independent. Reordering
     // that delete is reversible but must not lift the service block.
     const targets=[];
     if(change.includes('asm enable policy /Common/waf91_guard')){
      targets.push(['policyFirst','asm policy /Common/waf91_guard']);
     }else{
      assert.equal(module,'waf/global-disable');
      assert.match(change,/actions \{ 0 \{ asm disable \} \}/);
      const reordered=lines.slice(),i=reordered.indexOf('delete asm policy /Common/waf91_guard');
      assert.ok(i>1,module);
      reordered.splice(1,0,...reordered.splice(i,1));
      const early=await inspect(reordered.join('\n'));
      assert.equal(early.status,'PASS');
      assert.equal(early.manual_rollback.matches_baseline,true);
      assert.equal(early.rollback_gate.verified,true);
      assert.equal(early.native_verified,false);
      assert.equal(early.change_report.decision,'BLOCK');
      assert.ok(early.change_report.factors.some(f=>f.code==='ASM_DISABLED'&&f.points===80));
     }
     if(change.includes('forward select pool /Common/waf91_shop'))
      targets.push(['poolFirst','ltm pool /Common/waf91_shop']);
     for(const [key,name] of targets){
      const wrong=lines.slice(),i=wrong.indexOf('delete '+name);
      assert.ok(i>1,module);
      wrong.splice(1,0,...wrong.splice(i,1));
      const failed=await inspect(wrong.join('\n'));
      assert.equal(failed.status,'FAIL',module);
      assert.equal(failed.rollback_gate.verified,false);
      const m=failed.manual_rollback;
      assert.equal(m.matches_baseline,false);
      assert.equal(m.steps[0].status,'STAGED');
      assert.equal(m.steps[1].object,name);
      assert.equal(m.steps[1].status,'FAILED');
      assert.ok(m.steps.slice(2).every(s=>s.status==='SKIPPED'));
      const owner=change.split('\n').find(line=>line.startsWith('ltm policy ')&&
       line.includes(key==='poolFirst'?'forward select pool /Common/waf91_shop':'asm enable policy /Common/waf91_guard'));
      assert.ok(owner&&m.residual_objects.includes(name)&&m.residual_objects.includes(owner.split(' {')[0]),module);
      wafOrder[key]++;
     }
    }
    for(let j=0;j<lines.length;j++){
     const broken=lines.length===1?undo+'_absent':lines.filter((_,i)=>i!==j).join('\n');
     const missed=await inspect(broken);
     assert.equal(missed.status,'FAIL');
     assert.equal(missed.rollback_gate.verified,false);
     if(part==='routes'||waf||persistence||snat){
      assert.equal(missed.manual_rollback.matches_baseline,false);
      assert.ok(missed.manual_rollback.residual_objects.includes(lines[j].slice('delete '.length)),module);
     }
     if(held)structure.omissions++;
     else negativeControls++;
    }
    if(held)structure.held++;
    else verified++;
   }
  }
 }
 const rehearsals=await rehearsalAudit(native,selected);
 assert.equal(accepted,verified+rehearsals.total);
 assert.equal(accepted+rejected,observations);
 return {comparisons,accepted,rejected,corrections,verified,negativeControls,strictComparisons,rehearsals,
  ...(selected.some(part=>snatParts.includes(part))?{snatStructure}:{}),
  ...(selected.some(part=>persistenceParts.includes(part))?{persistenceStructure}:{}),
  ...(selected.some(part=>wafParts.includes(part))?{wafStructure,wafOrder}:{}),
  ...(selected.some(part=>firewallParts.includes(part))?{firewallStructure,syntheticAfm}:{}),
  freshDeviceCheck:false,committedRecovery:false,trafficVerified:false,deploymentEnabled:false};
}
// The minimal direction controls use the same profiles with context all.
function listenerCorrection(index){
 const i=index-224;
 if(i===1||i===2)return 224;
 if(i>=5&&i<=8)return 228;
}
if(import.meta.main){
 const groups={'--snat':['snat','translations'],'--persistence':['persistence','derived'],'--firewall':['firewall','filter'],'--waf':['waf','guards'],'--routing':['routes'],'--selection':['selection'],'--pools':['tiers','weights']};
 const selected=Object.keys(groups).filter(key=>process.argv.includes(key)).flatMap(key=>groups[key]);
 console.log(JSON.stringify(await serviceAudit(process.argv.includes('--native'),selected.length?selected:undefined),null,2));
}
