// Synthetic streams and shell functions only. No SSH, device data or VM.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {EventEmitter} from 'node:events';
import {existsSync} from 'node:fs';
import {registerHooks} from 'node:module';
import {PassThrough,Writable} from 'node:stream';
import {extendedOperation} from '../public/extended-operations.mjs';
import topics from './rc30-topics.json' with {type:'json'};

const subject=new URL('module106-survey.mjs?simulation',import.meta.url).href;
let open;
globalThis.survey106Transport=(...args)=>open(...args);
const hooks=registerHooks({
 resolve(name,ctx,next){
  if(ctx.parentURL===subject&&name==='../lib/plan-runtime.mjs')
   return {shortCircuit:true,url:'data:text/javascript,export const openGuest=globalThis.survey106Transport'};
  return next(name,ctx);
 }
});
const {survey,surveyProgram,surveyScope,vectors}=await import(subject).finally(()=>{
 hooks.deregister();delete globalThis.survey106Transport;
});
const ref={modules:'afm,asm,avr,gtm,ltm',disposableCopy:true,
 boot:'a'.repeat(64),saved:'b'.repeat(64),running:'c'.repeat(64)};
const first='PTY 17.5.1.6 0.0.25 nominal Standalone '+ref.running+' '+'d'.repeat(64)+' '+'e'.repeat(64);
const rows=vectors();
const ids=rows.map(([id])=>id);
const script=surveyProgram(ref);

test('the scope binds fifteen fixed, dependency-ordered batches and exact reverse order',()=>{
 assert.equal(surveyScope(),'5520b0698a35fd3aa3d995a867de1293d9032b6b8b7778cba1afcf603094e7a9');
 assert.equal(createHash('sha256').update(JSON.stringify(rows)).digest('hex'),surveyScope());
 const command=(module,task)=>{
  const op=extendedOperation(module,task);
  return [op.compile(op),'delete '+op.kind+' '+op.object];
 };
 const pool=command('gtm','DNS pool'),address=command('afm','Address list'),rules=command('afm','Rule list');
 const field='api-access-strict-mitigation';
 assert.ok(topics.topics['security bot-defense profile'][field].includes('disabled'));
 const expected={
  dns:[command('ltm-dns','DNS profile')],cache:[command('ltm-dns','Cache')],resolver:[command('ltm-dns','Resolver')],
  datacenter:[command('gtm','Data center')],'gtm-pool':[pool],'wide-ip':[pool,command('gtm','Wide IP')],
  'address-list':[address],'rule-list':[address,rules],policy:[address,rules,command('afm','Firewall policy')],
  analytics:[command('avr','Analytics profile')],logging:[command('security','Logging profile')],
  category:[command('urldb','Category')],app:[command('app','Application service')],dos:[command('afm','DoS profile')],
  'bot-strict':[['create security bot-defense profile /Common/qa_bot '+field+' disabled','delete security bot-defense profile /Common/qa_bot']]
 };
 assert.deepEqual(ids,Object.keys(expected));
 for(const [id,forward,reverse] of rows){
  assert.deepEqual(forward,expected[id].map(([create])=>create));
  assert.deepEqual(reverse,expected[id].map(([,undo])=>undo).reverse());
  for(const cmd of [...forward,...reverse]){
   assert.match(cmd,/^(?:create|delete) [\w./{} -]+$/);
   assert.doesNotMatch(cmd,/\b(?:ilx|auth|asm|waf|net|user|virtual|listener|submit|commit)\b|ltm rule\b/i);
  }
 }
 const external=vectors();
 external[0][1][0]='tampered';
 assert.deepEqual(vectors(),rows);
});

test('only pinned disposable profiles reach the validate-only PTY program',()=>{
 for(const key of ['boot','saved','running'])for(const value of [undefined,'',ref[key]+';foo',Array(64).fill('a')])
  assert.throws(()=>surveyProgram({...ref,[key]:value}));
 for(const patch of [{modules:'asm,ltm'},{modules:ref.modules+',dos'},{disposableCopy:false},{disposableCopy:1}])
  assert.throws(()=>surveyProgram({...ref,...patch}));
 assert.throws(()=>surveyProgram(ref,['anything']));
 assert.deepEqual(script.match(/submit cli transaction[^'\n]*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/\bcommit(?:_\w+)?\b|\b(?:save|load) sys config\b/i);
 assert.match(script,/send_line 'delete cli transaction'/);
 assert.ok(script.endsWith('unchanged && echo UNCHANGED'));
 assert.deepEqual(script.split('\n').filter(line=>line.startsWith('probe_pair ')),
  rows.map(([id,f,r])=>'probe_pair '+id+' '+f.length+' '+[...f,...r].map(c=>"'"+c+"'").join(' ')));
});

const bash=process.platform==='win32'?'C:\\Program Files\\Git\\bin\\bash.exe':'/bin/bash';
test('Bash syntax, split and combined argument boundaries, isolation and profile drift',{skip:!existsSync(bash)},()=>{
 const syntax=spawnSync(bash,['-n'],{input:script,encoding:'utf8'});
 assert.equal(syntax.status,0,syntax.stderr);
 // Only the survey dispatcher is exercised. Never execute the guard,
 // actual PTY, initial profile survey or any unmocked appliance command.
 // Exercise one batch of each size. The exact commands for all fifteen
 // entries are checked above. Avoid hundreds of Git Bash process forks.
 const cases=rows.filter(([id])=>['dns','wide-ip','policy'].includes(id));
 const body=script.slice(script.lastIndexOf('exec 3<&0 </dev/null')).split('\n').filter(line=>
  !line.startsWith('probe_pair ')||cases.some(([id])=>line.startsWith('probe_pair '+id+' '))).join('\n');
 assert.ok(body.startsWith('exec 3<&0 </dev/null'));
 function run({modules=ref.modules.split(','),level='nominal',saved=ref.saved,drift=0,diagnostic='CLEAN'}={}){
  const mock=[
   'set -o pipefail','mode=PTY','diagnostic='+diagnostic,'first="'+first.slice(4)+'"','running='+ref.running,'saved='+ref.saved,
   'tmsh(){ [[ "$*" = "-q list sys provision level" ]] || return 1;',
   ...modules.map(m=>"echo 'sys provision "+m+" {\n    level "+level+"\n}'"),
   "echo 'sys provision apm {\n    level none\n}'","}",
   'sha256sum(){ echo '+saved+'; }','digest(){ read -r digest; echo "$digest"; }',
   'guard_submission(){ (( ++steps != '+drift+' )) && [[ "$expected" = "$first" ]]; }',
   'interactive_check(){ local IFS="|"; echo "$*" >&2; echo CLEAN; }'
  ].join('\n');
  return spawnSync(bash,['--noprofile','--norc','-c',mock+'\n'+body],{
   encoding:'utf8',input:cases.map(([id])=>'CHECK '+id+'\n').join(''),timeout:12000});
 }
 const blocked=run({diagnostic:'MODULE_NOT_LICENSED'});
 assert.equal(blocked.status,95);
 assert.equal(blocked.stderr+blocked.stdout,'');
 const result=run();
 assert.equal(result.status,0,result.stderr);
 assert.deepEqual(result.stderr.trim().split(/\r?\n/),cases.flatMap(([,f,r])=>[f.join('|'),[...f,...r].join('|')]));
 assert.deepEqual(result.stdout.trim().split(/\r?\n/),[...cases.map(([id])=>id+'|CLEAN|CLEAN'),'UNCHANGED']);
 for(const fault of [{modules:['asm','ltm']},{modules:[...ref.modules.split(','),'dos']},
  {level:'minimum'},{saved:ref.running},{drift:3}]){
  const result=run(fault);
  assert.notEqual(result.status,0);
  assert.doesNotMatch(result.stdout,/UNCHANGED/);
  assert.equal(result.stderr.trim(),fault.drift?rows[0][1][0]:'');
 }
});

function fake({header=first,row='CLEAN|CLEAN',end='UNCHANGED',code=0,deny=false}={}){
 const sent=[];
 open=(guest,text)=>{
  assert.deepEqual(guest,[]);
  assert.equal(text,script);
  const child=new EventEmitter();
  child.stdout=new PassThrough();
  child.stdout.write(header+'\n');
  child.stdin=new Writable({
   write(bytes,encoding,done){
    const id=ids[sent.length];
    sent.push(bytes.toString());
    child.stdout.write(id+'|'+row+'\n');
    done();
   },
   final(done){
    child.stdout.end(end+'\n');
    queueMicrotask(()=>child.emit('close',code));
    done();
   }
  });
  return child;
 };
 return {sent,run:()=>survey([],async()=>!deny,ref)};
}

test('only validated forwards can reach the combined check, with no false acceptance or replay',async()=>{
 for(const row of ['CLEAN|CLEAN','STAGE|SKIPPED','INCONCLUSIVE|SKIPPED','REJECTED 01020036:3|SKIPPED',
  'CLEAN|REJECTED 01070295:3','CLEAN|INCONCLUSIVE','CLEAN|STAGE']){
  const {sent,run}=fake({row}),result=await run();
  assert.deepEqual(sent,ids.map(id=>'CHECK '+id+'\n'));
  const [forward,combined]=row.split('|');
  assert.deepEqual(result,{result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',build:'0.0.25',
   modules:ref.modules,validationOnly:true,productionApproved:false,cleanup:true,
   checks:ids.map(id=>({id,forward,combined}))});
 }
 for(const row of ['CLEAN|SKIPPED','SKIPPED|SKIPPED','STAGE|CLEAN','REJECTED 01020036:3|CLEAN',
   'CLEAN|CLEAN|extra','UNKNOWN|SKIPPED','REJECTED 01020036:2|SKIPPED']){
  const {run,sent}=fake({row});
  await assert.rejects(run(),/MODULE_SURVEY_INCOMPLETE/);
  assert.equal(sent.length,1);
 }
 for(const fault of [{header:first+' extra'},{header:first.replace(ref.running,ref.saved)},{deny:true},
  {end:'DRIFT'},{end:'UNCHANGED\nEXTRA'},{code:1}]){
  const {run,sent}=fake(fault);
  await assert.rejects(run(),/MODULE_SURVEY_INCOMPLETE/);
  if(fault.header||fault.deny)assert.equal(sent.length,0);
 }
});
