// Replay public evidence and inspect the generated script as text only.
// No survey execution, SSH transport, credentials or private device state.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {vectors,surveyProgram,surveyScope} from './extended106-trial.mjs';
import {operations as platform} from '../public/platform-operations.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const read=group=>readFileSync(new URL('../evidence/extended-106-'+group+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const pins={
 initial:'33b419881d8a86ba03acafff67e4966e25ae3fe73b66786f562fba31f3430a73',
 corrections:'3494f36d8d17df567d62dcd5b298b84ee169d0e2a6468b590f5e7dc3e1870087'
};
const profiles=['asm,ltm','apm,ltm'];
const vector=(group,id)=>vectors(group).find(([name])=>name===id).slice(1);
function outcome(group,id){
 return JSON.parse(read(group)).results.map(({checks})=>{
  const {forward,combined}=checks.find(entry=>entry.id===id);
  return [forward,combined];
 });
}
const both=(group,id,a,b)=>assert.deepEqual(outcome(group,id),[[a,b],[a,b]],id);

for(const [group,pin] of Object.entries(pins))test(group+' pairs bind the original ordered vectors to both profiles',()=>{
 const raw=read(group),record=JSON.parse(raw),inputs=vectors(group);
 assert.equal(hash(raw),pin);
 assert.equal(record.version,'1.06');
 assert.equal(record.matched,true);
 assert.ok(Number.isSafeInteger(record.observed)&&record.observed>0);
 assert.match(record.source,/^[0-9a-f]{40}$/);
 for(const digest of [record.grant,record.code])assert.match(digest,/^[0-9a-f]{64}$/);
 assert.equal(record.scope,hash(JSON.stringify(inputs)));
 assert.equal(inputs.length,group==='initial'?24:17);
 const ids=inputs.map(([id])=>id);
 assert.equal(new Set(ids).size,ids.length);
 assert.deepEqual(record.results.map(r=>r.modules),profiles);
 for(const row of record.results){
  assert.deepEqual([row.result,row.status,row.version,row.build,row.validationOnly,row.productionApproved,row.cleanup],
   ['OBSERVED','DISCARDED','17.5.1.6','0.0.25',true,false,true]);
  assert.deepEqual(row.checks.map(c=>c.id),ids);
  for(const {forward,combined} of row.checks){
   assert.match(forward,/^(?:CLEAN|STAGE|INCONCLUSIVE|REJECTED 01[0-9a-f]{6}:3)$/);
   if(forward==='CLEAN')assert.match(combined,/^(?:CLEAN|STAGE|INCONCLUSIVE|REJECTED 01[0-9a-f]{6}:3)$/);
   else assert.equal(combined,'SKIPPED');
  }
 }
 // Mutating an exported fixture must never change the next survey.
 inputs[0][1]='invalid';
 assert.equal(hash(JSON.stringify(vectors(group))),record.scope);
});

test('survey can stage fixed vectors and discard them, never submit a commit',()=>{
 const ref={boot:'a'.repeat(64),saved:'b'.repeat(64),running:'c'.repeat(64)};
 const script=surveyProgram(ref),lines=script.split('\n');
 // Pin all executable code outside the variable probe list. Validate the
 // actual list separately so changing the active group preserves coverage.
 const calls=lines.filter(line=>line.startsWith('probe_pair '));
 assert.equal(hash(lines.filter(line=>!line.startsWith('probe_pair ')).join('\n')),
  'f46c3ca0bb1144fb469632a658715f3c8b3e17a097ae14bec5427e3cd022fa89');
 assert.deepEqual(script.match(/submit cli transaction[^'\n]*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/\bcommit(?:_\w+)?\b|\bsave sys config\b|\bload sys config\b/i);
 assert.match(script,/send_line 'delete cli transaction'/);
 assert.ok(script.endsWith('unchanged && echo UNCHANGED'));
 assert.ok(calls.length>0);
 const active=calls.map(line=>{
  const m=/^probe_pair ([a-z][a-z0-9-]*) '([^']+)' '([^']+)'$/.exec(line);
  assert.ok(m);
  return m.slice(1);
 });
 assert.equal(hash(JSON.stringify(active)),surveyScope());
 for(const [id,forward,reverse] of [...active,...vectors('initial'),...vectors('corrections')]){
  assert.match(id,/^[a-z][a-z0-9-]*$/);
  assert.match(forward,/^(?:create|modify) [a-zA-Z0-9_./:{} -]{1,500}$/);
  assert.match(reverse,/^(?:delete|modify) [a-zA-Z0-9_./:{} -]{1,500}$/);
  assert.doesNotMatch(forward+' '+reverse,/\b(?:ilx|cli transaction|submit|commit)\b/i);
 }
 for(const key of Object.keys(ref))assert.throws(()=>surveyProgram({...ref,[key]:ref[key]+';other'}));
});

test('MCPD rejected the original chain. Both explicit corrections validated with the same delete',()=>{
 const [first,undo]=vector('initial','chain');
 both('initial','chain','REJECTED 01070315:3','SKIPPED');
 const prefix=first.slice(0,first.indexOf(' chain '));
 const keys='cert /Common/default.crt key /Common/default.key chain /Common/ca-bundle.crt';
 assert.deepEqual(vector('corrections','chain-explicit'),[prefix+' '+keys,undo]);
 assert.deepEqual(vector('corrections','chain-set'),[prefix+' cert-key-chain add { default { '+keys+' } }',undo]);
 for(const id of ['chain-explicit','chain-set'])both('corrections',id,'CLEAN','CLEAN');
 const chain=platform.find(op=>op.task==='Chain reference');
 assert.equal(chain.parse(first),null);
 assert.equal(chain.compile(chain),vector('corrections','chain-explicit')[0]);
});

test('resolver replacement controls do not turn an inconclusive add/delete into proven rollback',()=>{
 const prefix='modify sys dns name-servers ';
 const set=prefix+'replace-all-with { 192.0.2.18 }';
 assert.deepEqual(vector('initial','nameserver'),[prefix+'add { 192.0.2.18 }',prefix+'delete { 192.0.2.18 }']);
 both('initial','nameserver','CLEAN','INCONCLUSIVE');
 assert.deepEqual(vector('corrections','dns-first'),[set,prefix+'none']);
 assert.deepEqual(vector('corrections','dns-pair'),[set,prefix+'replace-all-with { 192.0.2.19 }']);
 for(const id of ['dns-first','dns-pair'])both('corrections',id,'CLEAN','CLEAN');
 both('initial','dns','CLEAN','CLEAN');
 for(const id of ['cache','resolver'])both('initial',id,'CLEAN','REJECTED 01020036:3');
});

test('staging refusals, uncertainty and MCPD rejections are distinct outcomes',()=>{
 const refused=['STAGE','SKIPPED'];
 assert.deepEqual(outcome('initial','dos'),[['CLEAN','REJECTED 01070295:3'],refused]);
 assert.deepEqual(outcome('initial','access-policy'),[refused,['REJECTED 01071c08:3','SKIPPED']]);
 assert.deepEqual(outcome('corrections','bot-defense'),[['REJECTED 01020036:3','SKIPPED'],refused]);
 assert.deepEqual(outcome('corrections','swg-profile'),[refused,['REJECTED 01071146:3','SKIPPED']]);
 for(const id of ['access-ldap','per-request','irule-body'])both('corrections',id,...refused);
 both('corrections','template','INCONCLUSIVE','SKIPPED');
 both('corrections','app','CLEAN','REJECTED 01020036:3');
 for(const id of ['device-group','traffic-group'])both('corrections',id,'CLEAN','CLEAN');
});

test('four recovery holds receive only absolute and relative /Common spellings in discarded transactions',async()=>{
 const {recoveryVectors,recoveryProgram,recoveryScope}=await import('./extended106-trial.mjs');
 const rows=recoveryVectors();
 assert.equal(rows.length,16);
 assert.equal(new Set(rows.map(r=>r[0])).size,16);
 assert.equal(recoveryScope(),'3bfd735629298c0a46e2b760677950a277aa4210910949922d044bd173cd0ad7');
 assert.notEqual(recoveryScope(),surveyScope());
 for(const [name,forward,undo] of rows){
  const [kind,a,b]=name.split('-');
  const [,original,inverse]=[...vectors('initial'),...vectors('corrections')].find(v=>v[0]===kind);
  const variant=(label,c)=>label==='absolute'?c:c.replace('/Common/','');
  assert.deepEqual([forward,undo],[variant(a,original),variant(b,inverse)]);
 }
 rows[0][1]='tamper';
 for(const modules of profiles){
  const ref={modules,running:hash('r'),saved:hash('s'),boot:hash('b')};
  const script=recoveryProgram(ref);
  assert.doesNotMatch(script,/tamper|submit cli transaction(?! validate-only)|commit_priority|save sys config/);
  assert.equal(script.match(/^probe_pair /gm).length,16);
  assert.throws(()=>recoveryProgram(ref,rows));
  assert.throws(()=>recoveryProgram({...ref,disposableCopy:true}));
  assert.throws(()=>recoveryProgram({...ref,modules:'ltm'}));
 }
});

test('paired name checks preserve the 28 combined refusals and four staging failures',async()=>{
 const {recoveryVectors,recoveryScope}=await import('./extended106-trial.mjs');
 const text=readFileSync(new URL('../evidence/recovery-106-names.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(text),'90826d681efd5c644ccdba8a8e20acf6d052131728f349a90930b2915c6c3ae4');
 const record=JSON.parse(text);
 assert.equal(record.scope,recoveryScope());
 assert.equal(record.managementRestored,true);
 assert.equal(record.baselineMatched,true);
 assert.equal(record.results.length,profiles.length);
 for(const [i,modules] of profiles.entries()){
  const checks=recoveryVectors().map(([id])=>{
   const dos=id.startsWith('dos-');
   if(dos&&modules==='apm,ltm')return {id,forward:'STAGE',combined:'SKIPPED'};
   return {id,forward:'CLEAN',combined:'REJECTED '+(dos?'01070295:3':'01020036:3')};
  });
  assert.deepEqual(record.results[i],{result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',
   build:'0.0.25',modules,validationOnly:true,productionApproved:false,cleanup:true,checks});
 }
});
