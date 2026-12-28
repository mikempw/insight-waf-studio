// Recorded validation-only controls plus synthetic readbacks and a local
// TMSH stub. These tests never create an object on an appliance.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {test} from 'node:test';
import {protectionRow,protectionUndo,protectionScope,protectionQualify,protectionReadback} from '../lib/protection107.mjs';
import {stageScope,stageVectors} from './stage106-cases.mjs';
import evidence from '../evidence/stage-106-controls.json' with {type:'json'};
import {operations} from '../public/access-operations.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const source=readFileSync(new URL('../lib/protection107.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const script=[source,
 'tmsh(){',
 ' [[ $# = 3 && $1 = -q && $2 = -c && $3 = "$QUERY" && -z ${LC_ALL:-} ]] || return 2',
 ' printf "%s" "$INVENTORY"',
 ' return "$RESULT"',
 '}',
 'protection_inventory "$KIND" "$TARGET"'
].join('\n');
const nominal=mods=>mods.split(',').map(m=>'sys provision '+m+' {\n    level nominal\n}\n').join('');
const combined=['apm,asm,ltm,swg','apm,asm,ltm'];
const filter=operations.find(op=>op.kind==='apm url-filter');
const staged=stageVectors();
for(const [id,measured,scope,setting] of [
 ['url-filter','apm,ltm','swg/URL filter','description qa'],
 ['bot-strict','asm,ltm','security/Bot defense','api-access-strict-mitigation disabled']
]){
 const [,command,undo]=staged.find(([key])=>key===id);
 const row=protectionRow(command);
 const {kind,key,object}=row;
 const target=key+' { '+setting+' }\n';
 const marker=(present,peers='')=>'# studio-protection '+key+' '+(present?'PRESENT':'ABSENT')+' '+sha(peers)+' COMPLETE\n';
 const levels=nominal(measured)+'sys provision avr { level none }\n';
 const before=levels+marker(false),after=levels+target+marker(true);
 const raw=(name,fields=setting)=>kind+' '+name+' {\n    '+fields+'\n}\n';
 const query='cd /Common; list '+kind+' '+setting.split(' ')[0];
 function project(inventory,{fail=false,result=0,target=object,namespace=kind}={}){
  const res=spawnSync(bash,['--noprofile','--norc','-c',script],{encoding:'utf8',timeout:10000,
   env:{...process.env,LC_ALL:'C',INVENTORY:inventory,RESULT:String(result),QUERY:query,KIND:namespace,TARGET:target}});
  assert.ifError(res.error);
  assert.equal(res.stderr,'');
  assert.equal(res.status,fail?1:0,inventory);
  if(fail)assert.equal(res.stdout,'');
  return res.stdout;
 }

 test(id+' binds one measured profile and one literal forward/inverse pair',()=>{
  assert.equal(evidence.scope,stageScope());
  assert.equal(evidence.results.length,2);
  assert.deepEqual(evidence.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
  for(const report of evidence.results){
   assert.deepEqual([report.version,report.build,report.validationOnly,report.productionApproved,report.status],
    ['17.5.1.6','0.0.25',true,false,'DISCARDED']);
   const accepted=report.modules===measured;
   assert.deepEqual(report.checks.filter(c=>c.id===id),[accepted?
    {id,forward:'CLEAN',combined:'CLEAN'}:{id,forward:'STAGE_SYNTAX_UNEXPECTED',combined:'SKIPPED'}]);
  }
  assert.deepEqual([row.module+'/'+row.task,row.family,row.create,row.extension],[scope,'protection',true,true]);
  assert.equal(command,'create '+key+' '+setting);
  assert.equal(undo,'delete '+key);
  assert.deepEqual(protectionScope(row,before),{modules:measured,source:'stage-106'});
  assert.equal(protectionUndo(row,undo),true);
  assert.deepEqual(protectionQualify([row],before),[undo]);
  assert.equal(protectionReadback(row,after,undo),true);
  assert.equal(protectionReadback(row,after.replaceAll('\n','\r\n'),undo,before),true);
  if(id==='url-filter'){
   assert.equal(filter.compile(filter),command);
   assert.throws(()=>filter.inverse(row,levels));
  }
 });

 test(id+' keeps new combined profiles separate and fails on changes to provisioning or peers',()=>{
  for(const modules of combined){
   const prefix=nominal(modules);
   const base=prefix+marker(false),post=prefix+target+marker(true);
   assert.deepEqual(protectionScope(row,post),{modules,source:'combined-candidate'});
   assert.deepEqual(protectionQualify([row],base),[undo]);
   assert.equal(protectionReadback(row,post,undo,base),true);
   assert.throws(()=>protectionReadback(row,post,undo,before),/PROTECTION_DRIFT/);
  }
  assert.throws(()=>protectionReadback(row,levels+target+marker(true,'peer'),undo,before),/PROTECTION_DRIFT/);
  for(const prefix of [nominal(measured==='apm,ltm'?'asm,ltm':'apm,ltm'),nominal('apm,asm,cgnat,fps,ltm,pem'),nominal('ltm'),
   nominal('apm,asm,ltm,swg,gtm'),nominal('apm,asm,cgnat,fps,ltm,swg'),levels+nominal('ltm'),
   levels.replace('nominal','minimum'),levels.replace('nominal','dedicated'),levels.replace('nominal','none')]){
   assert.throws(()=>protectionQualify([row],prefix+marker(false)));
   assert.throws(()=>protectionReadback(row,prefix+target+marker(true),undo));
  }
 });

 test(id+' rejects pre-existing, malformed, ambiguous or incomplete listings and tampered rows',()=>{
  assert.throws(()=>protectionQualify([row],after),/PROTECTION_EXISTS/);
  assert.throws(()=>protectionReadback(row,before,undo),/PROTECTION_READBACK/);
  for(const malformed of [levels,levels+target,levels+marker(true),levels+target+marker(false),after+marker(true),
   after.replace(sha(''),'partial'),after.replace('COMPLETE','PARTIAL'),after+'unexpected\n',after+'\n',
   levels+target+target+marker(true),after.replace(setting,setting+' unexpected'),after.replace(setting,'other'),
   after.replace(object,object.toUpperCase()),after.replace(object,'/Other/qa_filter'),null]){
   assert.throws(()=>protectionQualify([row],malformed));
   assert.throws(()=>protectionReadback(row,malformed,undo));
  }
  for(const bad of [null,command+'\n',command+'; list',undo,command.replace('/Common/',''),
   command.replace(object,'/Common/other'),command.replace(setting,'defaults-from /Common/bot-defense-balanced'),
   command.replace(setting,setting+' enabled'),command.replace(setting,'description other')])assert.equal(protectionRow(bad),null);
  for(const reverse of [null,command,undo+'\n',undo+' extra',undo.toUpperCase(),undo.replace(object,'/Common/other')]){
   assert.equal(protectionUndo(row,reverse),false);
   assert.throws(()=>protectionReadback(row,after,reverse));
  }
  for(const altered of [{...row,extra:true},{...row,family:'profiles'},{...row,command:undo},{...row,value:'enabled'},
   {...row,object:'/Common/other'},{...row,key:'other'},{...row,module:'ltm'},null]){
   assert.equal(protectionUndo(altered,undo),false);
   assert.throws(()=>protectionQualify([altered],before));
   assert.throws(()=>protectionReadback(altered,after,undo));
  }
  for(const items of [null,[],[row,row]])assert.throws(()=>protectionQualify(items,before));
 });

 test(id+' projects a complete namespace without disclosing peer data',{skip},()=>{
  const name=object.slice('/Common/'.length);
  const peerValue=id==='url-filter'?'description "Private test label"':'api-access-strict-mitigation enabled';
  const peer=raw('private_fixture',peerValue),digestInput='/Common/private_fixture '+peerValue;
  assert.equal(project(''),marker(false));
  const base=levels+project(peer);
  assert.equal(base,levels+marker(false,digestInput));
  assert.deepEqual(protectionQualify([row],base),[undo]);
  for(const spelling of [object,object.slice(1),name]){
   const post=levels+project(raw(spelling)+peer);
   assert.equal(post,levels+target+marker(true,digestInput));
   assert.equal(protectionReadback(row,post,undo,base),true);
  }
  for(const text of [peer+peer,peer+'warning\n',raw(name)+raw(object),raw(name.toUpperCase()),raw('/Other/'+name),
   raw(name,'unknown'),raw(name,setting+'\n    extra'),raw(name).slice(0,-2),'STUDIO_END\n','\n',peer+'Error: unavailable\n'])
   project(text,{fail:true});
  for(const patch of [{result:1},{target:'/Common/other'},{target:object+'\n'},{namespace:'ltm virtual'},
   {namespace:kind+'; quit'}])project(raw(name),{...patch,fail:true});
 });
}

test('unindented bot response pages remain in the exact profile, with independent sibling verification',{skip},()=>{
 const profile=['security bot-defense profile Common/qa_bot {',
  ...Array.from({length:81},(_,i)=>i<24?'<p>fixture</p>':'    nested '+i),'}',''].join('\n');
 const sibling='ltm pool Common/other { }\n';
 const observed='351792993586645532c28ac4614b38ef89251b5661e2fd33801a2b5d9bd2aa9b';
 const mock=source.replace(observed,createHash('sha256').update(profile).digest('hex'));
 const invoke=(input,phase='changed',reader=mock)=>spawnSync(bash,
  ['--noprofile','--norc','-c',reader+'\nbot_profile_peers "$1" /Common/qa_bot','test',phase],
  {input,encoding:'utf8',timeout:10000});
 assert.notEqual(invoke(profile,'changed',source).status,0);
 const restored=invoke(sibling+profile+sibling);
 assert.equal(restored.status,0,restored.stderr);
 assert.equal(restored.stdout,sibling+sibling);
 assert.equal(invoke(sibling,'original').stdout,sibling);
 assert.notEqual(invoke(profile,'original').status,0);
 for(const invalid of [sibling,profile+profile,profile.replace('fixture','edited'),profile.replace('nested 35','}'),
   profile.replace('nested 40','ltm pool Common/other { }'),profile.slice(0,-2)]){
  assert.notEqual(invoke(invalid).status,0);
 }
});
