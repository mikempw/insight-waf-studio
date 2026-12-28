// Synthetic listings only. No device connection or appliance result.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {test} from 'node:test';
import {profilesRow,profilesUndo,profilesQualify,profilesReadback} from '../lib/profiles-model106.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';
import {vectors} from './module106-survey.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const source=readFileSync(new URL('../lib/profiles-inventory106.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const program=[source,
 'tmsh(){',
 ' [[ $# = 3 && $1 = -q && $2 = -c && $3 = "$QUERY" ]] || return 2',
 ' printf "%s" "$INVENTORY"',
 ' return "$RESULT"',
 '}',
 'profiles_inventory "$KIND" "$TARGET"'
].join('\n');
const active=['afm','asm','avr','gtm','ltm'];
const level=(name,value='nominal')=>'sys provision '+name+' {\n    level '+value+'\n}\n';
const levels=active.map(name=>level(name)).join('')+level('apm','none');
const stats=extendedOperation('avr','Analytics profile'),logs=extendedOperation('security','Logging profile');
const builtins=['"Common/Log all requests"','"Common/Log illegal requests"','Common/global-network',
 'Common/internal-remote-logger-cloud-security-services','Common/local-bot-defense','Common/local-dos'];
const stock=op=>op===stats?'ltm profile analytics Common/analytics { defaults-from none }\n':
 builtins.map(name=>'security log profile '+name+' { }\n').join('');
const native=op=>op===stats?'ltm profile analytics Common/analytics {\n    defaults-from none\n}\n':
 builtins.map((name,i)=>'security log profile '+name+' {\n    description '+
  (i===0?'none':'"Private fixture description '+i+'"')+'\n}\n').join('');
const changed=op=>op.kind+' '+op.object.slice(1)+' {\n    '+
 (op===stats?'defaults-from Common/analytics':'description qa')+'\n}\n';
function project(op,inventory,{error=false,code=0,target=op.object,kind=op.kind}={}){
 const query=op===stats?'cd /; list ltm profile analytics recursive defaults-from':
  'cd /; list security log profile recursive description';
 const result=spawnSync(bash,['--noprofile','--norc','-c',program],{encoding:'utf8',timeout:15000,
  env:{...process.env,INVENTORY:inventory,KIND:kind,TARGET:target,QUERY:query,RESULT:String(code)}});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 assert.equal(result.status,error?1:0,inventory);
 if(error)assert.equal(result.stdout,'');
 return result.stdout;
}
for(const op of [stats,logs]){
 const command=op.compile(op),row=profilesRow(command),undo='delete '+op.kind+' '+op.object;
 const before=levels+stock(op),after=before+changed(op);
 test(op.task+' binds the existing wizard and survey commands and allows just the exact inverse',()=>{
  const survey=vectors().find(([id])=>id===(op===stats?'analytics':'logging'));
  assert.deepEqual(survey.slice(1),[[command],[undo]]);
  assert.deepEqual(row,{module:op.module,task:op.task,kind:op.kind,object:op.object,value:op.value,
   command,key:op.kind+' '+op.object,create:true,extension:true,family:'profiles'});
  assert.deepEqual(profilesQualify([row],before),[undo]);
  assert.equal(profilesUndo(row,undo),true);
  assert.equal(profilesReadback(row,after,undo),true);
  assert.equal(profilesReadback(row,after.replaceAll('\n','\r\n').replaceAll('Common/','/Common/'),undo,before),true);
  assert.throws(()=>profilesQualify([row],after),/PROFILES_EXISTS/);
  assert.throws(()=>profilesReadback(row,before,undo));
  for(const patch of [{value:'other'},{object:'/Common/not_it'},{family:'other'},{extension:false},
   {command:command+'\n'},{task:'other'},{kind:'other'},{module:'other'},{key:'other'},{create:false},{extra:true}]){
   const altered={...row,...patch};
   assert.equal(profilesUndo(altered,undo),false);
   assert.throws(()=>profilesQualify([altered],before));
   assert.throws(()=>profilesReadback(altered,after,undo));
  }
  for(const incorrect of [null,command,undo+'\n',undo+' extra',undo.replace('qa_','QA_')]){
   assert.equal(profilesUndo(row,incorrect),false);
   assert.throws(()=>profilesReadback(row,after,incorrect));
  }
  for(const bad of [[],[row,row],null,[null]])assert.throws(()=>profilesQualify(bad,before));
 });
 test(op.task+' requires exact provisioning, parent and stock markers, and a new unambiguous name',()=>{
  for(const id of active)for(const alt of ['',level(id,'none'),level(id,'minimum'),level(id,'dedicated')]){
   const mismatched=before.replace(level(id),alt);
   assert.throws(()=>profilesQualify([row],mismatched),/PROFILES_PROVISIONING/);
   assert.throws(()=>profilesReadback(row,mismatched+changed(op),undo),/PROFILES_PROVISIONING/);
  }
  for(const marker of stock(op).trimEnd().split('\n')){
   assert.throws(()=>profilesQualify([row],before.replace(marker+'\n','')),/PROFILES_NAMESPACE/);
   assert.throws(()=>profilesReadback(row,after.replace(marker+'\n',''),undo),/PROFILES_NAMESPACE/);
  }
  for(const bad of [before+level('pem'),before+level('ltm'),before+stock(op),
   before+stock(op===stats?logs:stats),before+op.kind+' Common/unexpected { }\n',before+'invalid\n',
   before+changed(op).replace('qa_','QA_'),before+'\0',before+changed(op).slice(0,-2)]){
   assert.throws(()=>profilesQualify([row],bad));
   assert.throws(()=>profilesReadback(row,bad+changed(op),undo));
  }
  for(const wrong of [after+changed(op),after.replace('qa_','other_'),after.replace('\n    '+(op===stats?'defaults-from':'description'),
   '\n    hidden flag\n    field'),after.replace(op===stats?'defaults-from Common/analytics':'description qa',
   op===stats?'defaults-from Common/other':'description other')])
   assert.throws(()=>profilesReadback(row,wrong,undo));
  assert.throws(()=>profilesReadback(row,after+level('pem','none'),undo,before),/PROFILES_DRIFT/);
 });
 test(op.task+' never interprets command extensions, protected names or the other profile template',()=>{
  for(const unsupported of [command+'\n',command+'; list',command+' ',command.replace('create','modify'),
   command.replace(op.object,'/Common/recursive'),command.replace(op.object,'/Other/somewhere'),
   command.replace(op.object,op===stats?'/Common/ANALYTICS':'/Common/Local-Dos')])
   assert.equal(profilesRow(unsupported),null);
  const alternate=profilesRow(op.compile({...op,object:'/Common/app_test',value:op===stats?op.value:'audit_only'}));
  const [reverse]=profilesQualify([alternate],before);
  const newBody=changed(op).replace(op.object.slice(1),'Common/app_test').replace('description qa','description audit_only');
  assert.equal(profilesReadback(alternate,before+newBody,reverse),true);
  assert.throws(()=>profilesReadback(alternate,after,reverse));
 });
 test(op.task+' fixed shell reads keep stock descriptions private and preserve the target field',{skip},()=>{
  const raw=native(op),pre=project(op,raw),post=project(op,raw+changed(op));
  assert.doesNotMatch(pre+post,/Private fixture description/);
  assert.deepEqual(profilesQualify([row],levels+pre),[undo]);
  assert.equal(profilesReadback(row,levels+post,undo,levels+pre),true);
  for(const broken of ['',raw.slice(0,-1),raw+raw,raw+'unexpected\n',raw+changed(op).replace('qa_','QA_'),
   raw+changed(op).replace('\n}','\n    extra hidden\n}'),raw+changed(op)+changed(op)])
   project(op,broken,{error:true});
  project(op,raw,{error:true,code:1});
  project(op,raw,{error:true,target:op.object+'; list'});
  project(op,raw,{error:true,kind:'other'});
 });
}
