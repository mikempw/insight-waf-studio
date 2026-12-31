// The production program is parsed only. Guest exercises replace all
// appliances, credentials, journal actions, lock operations and spool paths.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {hash} from '../lib/live-verify.mjs';
import {waftTrialScope,waftRow,waftProgram,qualifiedWaft} from '../lib/waft107-qualification.mjs';
import {pairedWaft107,ve107Form} from '../public/ve-scope107.mjs';
import {compileProposal,inverseLines,qualifyTransaction} from '../lib/verified-plan.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {pairedState,pairedUndo,pairedShell} from '../lib/paired107.mjs';
import {planRequest,readback} from '../lib/plan-mcp.mjs';
import {builder} from './temporal-attended.mjs';
import {wafPolicyFixture} from './waf107-policy.mjs';
import {splitWaf107} from './waf107-split.mjs';

const {change,rollback:undo,base,declaration}=splitWaf107().detached;
const rows=compileProposal(change),make=await builder();
const get=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const absent='STUDIO107 waft asm,ltm ABSENT COMPLETE\n',held=absent.replace('ABSENT','TRANSPARENT');
const snapshot=id=>'17.5.1.6 0.0.25 nominal Standalone '+[id,'ltm','network'].map(hash).join(' ');
const plan={format:2,waftScope:waftTrialScope,change,undo,boot:hash('boot'),original:snapshot('empty'),
 changed:snapshot('held'),untouched:hash('saved'),after:hash(held)};
const bash=process.platform==='win32'?join(process.env.ProgramFiles,'Git/bin/bash.exe'):'/bin/bash';
const syntax={skip:!existsSync(bash)&&'Requires Bash'};

test('the detached policy binds one direct operation, both real inverse-only trials and no other method',()=>{
 assert.equal(waftTrialScope,wafPolicyFixture());
 assert.equal(hash(declaration),'00bb8c61a50011604299a3d3affe43244ab82af6f0ee0135b67772752986b1cf');
 assert.deepEqual(rows,[waftRow]);
 assert.deepEqual(pairedUndo(rows),[undo]);
 assert.throws(()=>pairedShell(rows));
 assert.deepEqual(inverseLines(rows,undo),[undo]);
 for(const bad of [undo+'\n',undo.replace('guard','other'),change,undo+'\n'+undo])
  assert.throws(()=>inverseLines(rows,bad));
 for(const bad of [change+'\n'+undo,change+'\n'+change,change+' ',change.replace('disabled','enabled'),
  change.replace('qa_guard','other'),change.replace('active','inactive'),declaration,undo,'studio-file107-waft'])
  assert.throws(()=>planRequest('review',{change:bad}));
 for(const patch of [{id:'rule'},{command:change+' '},{merge:declaration},{extra:'new'},{task:'Policy attachment'}]){
  const altered=[{...waftRow,...patch}];
  assert.throws(()=>pairedUndo(altered));
  assert.throws(()=>qualifiedWaft(altered,[undo]));
  assert.throws(()=>make('deploy',plan,altered));
 }
 assert.throws(()=>qualifiedWaft(rows,[change]));
 assert.equal(!!ve107Form('asm','WAF policy'),pairedWaft107);
 if(pairedWaft107){
  assert.equal(requireExtendedQualification(rows),true);
  assert.equal(qualifiedWaft(rows,[undo]),true);
 }else{
  assert.throws(()=>requireExtendedQualification(rows));
  for(const action of ['inspect','review','deploy'])assert.throws(()=>make(action,plan,rows));
 }
});

test('exact profile, absent preimage, matching effective readback and strict native/WASM undo',async()=>{
 assert.equal(pairedState(rows,absent,false),true);
 assert.doesNotThrow(()=>readback(rows,held,undo));
 assert.throws(()=>readback(rows,held));
 for(const raw of [held,absent.trim(),absent+absent,absent.replace('asm','apm'),absent.replace('asm','apm,asm'),absent.replace('waft','request')])
  await assert.rejects(qualifyTransaction(raw,change,plan.original));
 for(const raw of [absent,held.trim(),held+held,held.replace('TRANSPARENT','PRESENT'),held.replace('asm','apm'),held.replace('TRANSPARENT','BLOCKING')])
  assert.throws(()=>readback(rows,raw,undo));
 await assert.rejects(qualifyTransaction(absent,change,plan.original.replace('0.0.25','0.0.26')));
 if(!pairedWaft107)return assert.rejects(qualifyTransaction(absent,change,plan.original));
 const review=await qualifyTransaction(absent,change,plan.original);
 assert.deepEqual([review.waftScope,review.undo,review.baseline,review.modeled,review.decision],[waftTrialScope,undo,hash(absent),hash(base),'REVIEW']);
 assert.match(review.risks[0].reason,/content, traffic protection and listener attachment remain unverified/);
});

test('private program includes only the approved direct commands and archived guest export checker',syntax,()=>{
 assert.equal(get('../lib/waft107-export.sh'),get('attended-waf-export.sh'));
 for(const action of pairedWaft107?['inspect','review','deploy','rollback']:['rollback']){
  const code=make(action,plan,rows);
  assert.equal(code,waftProgram(action,plan,rows));
  assert.ok(Buffer.byteLength(code)<110000);
  assert.ok(code.includes(get('attended-waf-export.sh')));
  assert.ok(code.includes('payload='+Buffer.from(declaration).toString('base64')));
  assert.ok(code.includes('tmsh -q load sys config verify merge file "$file"'));
  assert.doesNotMatch(code,/commit_plan|commit_priority|load sys config merge file|modify sys provision|delete security bot-defense|publish asm policy|interactive_check "\$create"/);
  const r=spawnSync(bash,['--noprofile','--norc','-n'],{input:code,encoding:'utf8',timeout:10000,windowsHide:true});
  assert.ifError(r.error);assert.equal(r.status,0,r.stderr);
 }
 for(const bad of [{format:1},{waftScope:hash('other')},{change:undo},{undo:change},{changed:plan.original},
  {after:hash(absent)},{boot:'invalid'},{untouched:'bad'},{original:plan.original+';quit'}])
  assert.throws(()=>make('rollback',{...plan,...bad},rows));
});
