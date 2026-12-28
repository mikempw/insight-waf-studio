// Recorded validation-only results, synthetic result streams and a
// stubbed name lookup. No guest, credentials or real tmsh process.
import assert from 'node:assert/strict';
import test from 'node:test';
import {existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {cacheProgram,cacheResults,cacheScope,cacheVectors} from './cache107.mjs';
import {trialProfile} from './profile107.mjs';
import {diagnosticVectors} from './module106-diagnostics.mjs';
import {vectors} from './extended106-trial.mjs';
import {surveyScope} from './module106-survey.mjs';
import initial from '../evidence/extended-106-initial.json' with {type:'json'};
import survey from '../evidence/module-106-survey.json' with {type:'json'};

const hashes={
 empty:'e848ebb53047379f4a35bf791fcfd0e946bc427c0ab5b6d270ae1452403b7035',
 'retained-cache':'55f5a6bbaff84f443ce5a77fa41a70af21cabb97e065be973b03c8fb69dd4b00',
 'retained-resolver':'833c3b94d6a8137fc43b27b18782a66378b9f68948fd57689e5a6e21c4e60da0'
};
const ref={name:'F5BIGIP1',modules:trialProfile,disposableCopy:true,
 ...Object.fromEntries(['target','config','point','boot','running','saved'].map((k,i)=>[k,String(i).repeat(64)]))};
const missing='REJECTED 01020036:3';
const blocked=result=>{
 assert.equal(result.validationOnly,true);
 for(const property of ['rollbackVerified','deploymentEnabled','productionApproved'])assert.equal(result[property],false);
};
for(const family of ['cache','resolver']){
 test(family+' keeps the original failed pair and varies only the inverse spelling',()=>{
  const [,create,remove]=vectors('initial').find(([id])=>id===family);
  assert.deepEqual(diagnosticVectors(family,'empty')[4].commands,[create,remove]);
  assert.deepEqual(initial.results.map(x=>x.modules),['asm,ltm','apm,ltm']);
  assert.equal(survey.scope,surveyScope());
  assert.deepEqual(survey.reports.map(r=>r.slot),[1,2]);
  for(const evidence of [...initial.results,...survey.reports.map(r=>r.result)]){
   assert.equal(evidence.status,'DISCARDED');
   assert.equal(evidence.validationOnly,true);
   assert.deepEqual(evidence.checks.find(c=>c.id===family),{id:family,forward:'CLEAN',combined:missing});
  }
  const rows=cacheVectors('empty').filter(([id])=>id.startsWith(family+'-'));
  assert.deepEqual(rows[0].slice(1),[[remove],[create]]);
  assert.deepEqual(rows[1].slice(1),[[create,create],[remove,remove]]);
  const root=remove.replace('delete ltm','delete /ltm');
  const variants=[remove,remove.replace('/Common/',''),root,root.replace('/Common/','')];
  assert.deepEqual(rows.slice(2).map(r=>r.slice(1)),variants.map(undo=>[[create],[undo]]));
  const retained=cacheVectors('retained-'+family);
  assert.deepEqual(retained[0].slice(1),[[create],[remove]]);
  assert.deepEqual(retained.slice(1).map(r=>r.slice(1)),variants.map(undo=>[[undo],[create]]));
 });
}
test('scope is deterministic, detached from callers and restricted to identified disposable copies',()=>{
 for(const [state,hash] of Object.entries(hashes)){
  const rows=cacheVectors(state);
  assert.equal(rows.length,state==='empty'?12:5);
  assert.equal(new Set(rows.map(r=>r[0])).size,rows.length);
  rows[0][1].push('untrusted');
  assert.equal(cacheScope(state),hash);
  assert.ok(!cacheProgram(ref,state).includes('untrusted'));
 }
 for(const bad of [null,'retained','empty\n','app','__proto__',{},true]){
  assert.throws(()=>cacheVectors(bad));
  assert.throws(()=>cacheScope(bad));
  assert.throws(()=>cacheProgram(ref,bad));
 }
 for(const key of Object.keys(ref))assert.throws(()=>cacheProgram({...ref,[key]:undefined},'empty'));
 for(const patch of [{name:'other'},{disposableCopy:false},{modules:'asm,ltm'},{target:'1'.repeat(63)},{boot:ref.boot+'; command'}])
  assert.throws(()=>cacheProgram({...ref,...patch},'empty'));
 assert.throws(()=>cacheVectors('empty','extra'));
 assert.throws(()=>cacheProgram(ref,'empty','extra'));
});

const negative='REJECTED 01020066:3|SKIPPED';
const sample=(state,overrides={})=>cacheVectors(state).map(([id])=>{
 const fallback=id.endsWith('-absent')?missing+'|SKIPPED':/-(?:duplicate|exists)$/.test(id)?negative:
  state==='empty'?'CLEAN|'+missing:'CLEAN|CLEAN';
 return id+'|'+(overrides[id]??fallback);
}).concat('UNCHANGED');
function outcome(state,patch){
 const lines=sample(state,patch);
 const data=cacheResults(state,Object.freeze(lines),0);
 blocked(data);
 assert.equal(data.scope,cacheScope(state));
 assert.deepEqual(data.checks.map(r=>r.id+'|'+r.forward+'|'+r.combined),lines.slice(0,-1));
 return data.findings[0];
}
test('combined rejection is separate from stage failures, inconclusive controls and spelling alternatives',()=>{
 assert.deepEqual(outcome('empty'),{id:'cache',status:'COMBINED_REJECTED',cleanPairs:[]});
 for(const [id,verdict,status] of [
  ['absent','CLEAN|CLEAN','NEGATIVE_ACCEPTED'],['absent',negative,'NEGATIVE_UNCONFIRMED'],
  ['duplicate','INCONCLUSIVE|SKIPPED','NEGATIVE_UNCONFIRMED'],
  ['exact','CLEAN|STAGE','COMBINED_UNCONFIRMED'],['exact','CLEAN|INCONCLUSIVE','COMBINED_UNCONFIRMED'],
  ['root','STAGE|SKIPPED','INCONSISTENT_FORWARD'],['exact','CLEAN|CLEAN','COMBINED_CLEAN']
 ])assert.equal(outcome('empty',{['cache-'+id]:verdict}).status,status);
 assert.deepEqual(outcome('empty',{'cache-root-local':'CLEAN|CLEAN'}),
  {id:'cache',status:'ALTERNATIVE_ONLY',cleanPairs:['cache-root-local']});
 const mixed=cacheResults('empty',sample('empty',{'resolver-exact':'CLEAN|CLEAN'}),0);
 assert.deepEqual(mixed.findings.map(f=>f.status),['COMBINED_REJECTED','COMBINED_CLEAN']);
 blocked(mixed);
});
test('a clean retained inverse cannot confer deployment or prove committed rollback',()=>{
 for(const family of ['cache','resolver']){
  const state='retained-'+family;
  assert.equal(outcome(state).status,'DELETE_RECREATE_CLEAN');
  for(const [result,status] of [['STAGE|SKIPPED','FORWARD_UNCONFIRMED'],[missing+'|SKIPPED','FORWARD_REJECTED'],
   ['CLEAN|'+missing,'DELETE_CLEAN_RECREATE_REJECTED'],['CLEAN|INCONCLUSIVE','COMBINED_UNCONFIRMED']]){
   const patch=Object.fromEntries(cacheVectors(state).slice(1).map(([id])=>[id,result]));
   assert.equal(outcome(state,patch).status,status);
  }
 }
});
test('a redacted transcript must be complete and ordered with exact PTY verdicts and successful exit',()=>{
 const lines=sample('empty');
 for(const bad of [lines.slice(1),lines.slice(0,-1),lines.toReversed(),lines.with(0,lines[1]),[...lines,'EXTRA'],
  lines.with(0,lines[0]+'|extra'),lines.with(1,42),lines.with(2,'cache-exact|STAGE|CLEAN'),
  lines.with(2,'cache-exact|CLEAN|SKIPPED'),lines.with(2,'cache-exact|CLEAN|REJECTED 01020036:2'),
  lines.with(2,'cache-exact|CLEAN|REJECTED 01020036:3: diagnostic'),lines.with(-1,'DRIFT')])
  assert.throws(()=>cacheResults('empty',bad,0));
 assert.throws(()=>cacheResults('empty',lines,1));
 assert.throws(()=>cacheResults('empty',lines,'0'));
 assert.throws(()=>cacheResults('retained-cache',sample('retained-resolver'),0));
});

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
test('program retains lock, per-probe permission, validation-only, PTY discard and namespace checks',{skip},()=>{
 for(const state of Object.keys(hashes))for(const modules of [trialProfile,'afm,asm,avr,gtm,ltm']){
  const program=cacheProgram({...ref,modules},state);
  assert.match(program,/guard_submission && levels &&/);
  assert.match(program,/CHECK \$id/);
  assert.ok(program.includes('\\(/Common\\)'));
  assert.match(program,/submit cli transaction validate-only/);
  assert.match(program,/send_line 'delete cli transaction'/);
  assert.doesNotMatch(program,/submit cli transaction(?! validate-only)|\bcommit\b|\b(?:save|load) sys config/);
  const rows=cacheVectors(state);
  assert.deepEqual(program.split('\n').filter(line=>line.startsWith('probe_pair ')),rows.map(([id,a,b])=>
   'probe_pair '+id+' '+a.length+' '+[...a,...b].map(s=>"'"+s+"'").join(' ')));
  const syntax=spawnSync(bash,['--noprofile','--norc','-n'],{input:program,encoding:'utf8',timeout:10000});
  assert.ifError(syntax.error);
  assert.equal(syntax.status,0,syntax.stderr);
 }
});
test('only all-empty namespaces or an exact independent retained fixture can reach the probe',{skip},()=>{
 const script=['set -o pipefail','tmsh(){',
  ' [[ $1 = -q && $2 = -c && $3 = "cd /; list recursive ltm dns cache $kind" ]] || return 1',
  ' case "$kind" in',
  '  transparent) printf "%s" "$transparent" ;;',
  '  resolver) printf "%s" "$resolver" ;;',
  '  validating-resolver) [[ "$deny" = no ]] || return 1; printf "%s" "$validating" ;;',
  '  *) return 1 ;;',' esac','}',
  'transparent=""; resolver=""; validating=""; deny=no'];
 for(const state of Object.keys(hashes)){
  const generated=cacheProgram(ref,state);
  const definition=generated.slice(generated.indexOf('cache_inventory(){'),generated.indexOf('unchanged(){'));
  assert.match(definition,/^cache_inventory\(\)\{/);
  const variable=state==='retained-resolver'?'resolver':'transparent';
  const object='ltm dns cache '+variable+' Common/studio_'+(variable==='resolver'?'resolver':'cache')+' { description Regional }';
  script.push(definition,'transparent=""; resolver=""; validating=""; deny=no',
   state==='empty'?'cache_inventory || exit 1':'if cache_inventory; then exit 2; fi',
   variable+"='"+object+"'",state==='empty'?'if cache_inventory; then exit 3; fi':'cache_inventory || exit 4',
   variable+"='"+object.replace('Regional','other')+"'",'if cache_inventory; then exit 5; fi',
   variable+"='"+(state==='empty'?'':object)+"'","validating='private diagnostic'",'if cache_inventory; then exit 6; fi',
   'validating=""; deny=yes','if cache_inventory; then exit 7; fi');
 }
 const run=spawnSync(bash,['--noprofile','--norc'],{input:script.join('\n')+'\n',encoding:'utf8',timeout:10000});
 assert.ifError(run.error);
 assert.equal(run.stdout,'');
 assert.equal(run.status,0,run.stderr);
});

import dns107 from '../evidence/dns-107.json' with {type:'json'};
import {dnsScope} from './module106-survey.mjs';
test('both originals agree on missing and duplicate controls and reject all four combined inverse forms',()=>{
 assert.equal(dns107.scope,dnsScope());
 assert.equal(dns107.managementRestored&&dns107.baselineMatched,true);
 assert.deepEqual(dns107.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const [i,r] of dns107.results.entries()){
  assert.equal(r.status,'DISCARDED');
  assert.equal(r.validationOnly&&r.cleanup,true);
  assert.equal(r.productionApproved,false);
  assert.deepEqual(r.checks,cacheVectors('empty').map(([id])=>{
   if(id.endsWith('-absent'))return {id,forward:'REJECTED 01020036:3',combined:'SKIPPED'};
   if(id.endsWith('-duplicate'))return {id,forward:'REJECTED 01020066:3',combined:'SKIPPED'};
   return {id,forward:'CLEAN',combined:'REJECTED 01020036:3'};
  }));
  const replay=cacheResults('empty',[...r.checks.map(c=>[c.id,c.forward,c.combined].join('|')),'UNCHANGED'],0);
  assert.deepEqual(replay.findings,dns107.findings[i]);
  assert.ok(replay.findings.every(f=>f.status==='COMBINED_REJECTED'&&f.cleanPairs.length===0));
  assert.equal(replay.rollbackVerified,false);
 }
});
