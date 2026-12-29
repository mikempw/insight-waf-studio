// Synthetic byte streams only. No actual configuration or VM access.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import test from 'node:test';
import {cacheDiagnosticProgram,parseCacheDiagnostic} from './cache107-diagnostic.mjs';
import data from './rc30-topics.json' with {type:'json'};
const {topics}=data;

const sha=s=>createHash('sha256').update(s).digest('hex');
const before='sys global-settings {\n    hostname test.invalid\n}\n';
const after='ltm profile dns Common/dns { }\n';
const ref={name:'F5BIGIP1',modules:'apm,asm,ltm',disposableCopy:true,boot:sha('boot'),
 saved:sha('saved'),running:sha(before+after),target:sha('target'),config:sha('config'),point:sha('point')};
const python=process.platform==='win32'?'python':'python3';
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const executable='/usr/bin/python -E -S -B -c ';
const key=family=>'ltm dns cache '+(family==='cache'?'transparent':'resolver')+' Common/studio_'+family;
const stanza=(family,body='    description Regional\n')=>key(family)+' {\n'+body+'}\n';
const noDisclosure=s=>assert.doesNotMatch(s,/private|secret|test.invalid|Common|Regional|[a-f0-9]{64}/i);
function projector(family){
 const script=cacheDiagnosticProgram(ref,family);
 const source=script.split(executable)[1].split(') || exit 72')[0];
 assert.ok(source.startsWith("'")&&source.endsWith("'"));
 const text=source.slice(1,-1).replaceAll("'\\''","'");
 assert.equal(source,quote(text));
 return text;
}
function observe(family,data,ok=true){
 // Only the pure stdin projector runs, outside the read-only shell.
 const result=spawnSync(python,['-I','-S','-B','-c',projector(family)],{input:data,encoding:'utf8',timeout:5000});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 assert.equal(result.status,ok?0:1);
 noDisclosure(result.stdout);
 if(!ok)return assert.equal(result.stdout,'');
 assert.match(result.stdout,/^[01] [01]( [a-z0-9-]+)*\r?\n$/);
 return parseCacheDiagnostic(family,'CACHE107 '+family+' '+result.stdout.trimEnd());
}
test('only a known disposable copy and one fixed fixture can produce the single read',()=>{
 for(const family of ['cache','resolver'])for(const name of ['F5BIGIP1','F5BIGIP2']){
  const script=cacheDiagnosticProgram({...ref,name},family);
  assert.equal(script.match(/tmsh -q -c 'cd \/; list recursive'/g)?.length,1);
  assert.doesNotMatch(script,/\b(create|modify|delete|submit|save|load|commit|restore)\b/);
  assert.equal(script.match(/^same_copy \|\| exit/gm)?.length,2);
  assert.match(script,/set -eo pipefail/);
 }
 for(const key of Object.keys(ref))assert.throws(()=>cacheDiagnosticProgram({...ref,[key]:undefined},'cache'));
 for(const patch of [{disposableCopy:false},{modules:'asm,ltm'},{name:'other'},{running:ref.running+'\n'}])
  assert.throws(()=>cacheDiagnosticProgram({...ref,...patch},'resolver'));
 for(const other of ['transparent','cache;list','other','__proto__',null])assert.throws(()=>cacheDiagnosticProgram(ref,other));
 assert.throws(()=>cacheDiagnosticProgram(ref,'cache','extra'));
});
for(const family of ['cache','resolver']){
 test(family+' only reveals allowlisted top-level names without appliance values',()=>{
  const names=Object.keys(topics[key(family).split(' Common/')[0]]).sort();
  const body=names.toReversed().map(name=>'    '+name+' '+(name==='description'?'Regional':'private-value')+'\n').join('');
  assert.deepEqual(observe(family,before+stanza(family,body)+after),
   {fields:names,descriptionMatches:true,remainderMatches:true});
  const nested=stanza(family,'    private-field {\n        description Regional\n        rrset-rotate private-value\n    }\n'+
   '    SECRET_code "secret } { text"\n    description "private value"\n    local-zones { }\n');
  assert.deepEqual(observe(family,before+nested+after),
   {fields:['description','local-zones'],descriptionMatches:false,remainderMatches:true});
  assert.deepEqual(observe(family,before+stanza(family,'    root-hints { }\n')+after),
   {fields:family==='resolver'?['root-hints']:[],descriptionMatches:false,remainderMatches:true});
 });
 test(family+' removes only the exact stanza and compares every other byte in order',()=>{
  const fixture=stanza(family,'    description "Regional"\n').replace(' Common/',' /Common/');
  assert.deepEqual(observe(family,before+fixture+after),{fields:['description'],descriptionMatches:true,remainderMatches:true});
  for(const text of [after+fixture+before,before.replace('hostname',' hostname')+fixture+after,
   before+fixture+after+'ltm pool Common/private { }\n'])
   assert.deepEqual(observe(family,text),{fields:['description'],descriptionMatches:true,remainderMatches:false});
 });
}
test('no result for missing, ambiguous, nested or incomplete declarations',()=>{
 const target=stanza('cache');
 for(const data of [before+after,before+stanza('resolver'),target+target,target+target.replace(' Common/',' /Common/'),
  target+target.replace('studio_cache','studio_CACHE'),target.replace('Common/','Private/'),
  target.replace('Regional','Regional\n    description Regional'),target.slice(0,-1),
  target.replace('Regional','Regional\0secret'),target.replace('Regional','"Regional'),
  'ltm rule Common/private {\n'+target+'}\n',target+'extra-output\n',target+key('cache')+' {\n'])
  observe('cache',data,false);
});
test('result parser rejects any extra output, unknown fields, mismatched identity and inconsistent flags',()=>{
 const line='CACHE107 cache 1 1 description';
 for(const data of [line+'\n',line+' '+sha('private'),line+' unknown',line+' description',line+' app-service',
  line+' root-hints',line.replace('cache','resolver'),line.replace('1 1','yes 1'),'CACHE107 cache 1 0',
  'CACHE107 cache 0 0  description','',null,{},'A'.repeat(601)])
  assert.throws(()=>parseCacheDiagnostic('cache',data),{message:'CACHE_DIAGNOSTIC_UNCONFIRMED'});
});

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
test('failed pipeline and changed boot withhold a complete and otherwise matching response',
 {skip:!existsSync(bash)&&'Requires Bash'},()=>{
 const stub=[
  'sha256sum(){ case "$1" in',
  ' /proc/sys/kernel/random/boot_id) if [[ "$drift" = yes && "${result:-}" != "" ]];then echo changed;else echo '+ref.boot+';fi ;;',
  ' /config/bigip.conf) echo simulated ;;',
  ' "") read -r value; echo '+ref.saved+' ;;',
  ' *) return 1 ;; esac; }',
  'timeout(){ printf "%s" "$inventory";echo private >&2;return "$status"; }'
 ].join('\n');
 const script=cacheDiagnosticProgram(ref,'cache').replace(executable,python+' -E -S -B -c ');
 for(const [status,drift,exit] of [[0,'no',0],[1,'no',72],[0,'yes',73]]){
  const run=spawnSync(bash,['--noprofile','--norc'],{input:stub+'\n'+script+'\n',encoding:'utf8',timeout:10000,
   env:{...process.env,inventory:before+stanza('cache')+after,status:String(status),drift}});
  assert.ifError(run.error);
  assert.equal(run.status,exit,run.stderr);
  assert.equal(run.stderr,'');
  assert.equal(run.stdout,exit===0?'CACHE107 cache 1 1 description\n':'');
 }
});
