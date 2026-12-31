// Synthetic lists and stubbed tmsh only. No guest transport or lifecycle.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import test from 'node:test';
import {detachedInventory,detachedDiagnosticProgram,parseDetachedDiagnostic} from './detached107-inventory.mjs';
import data from './rc30-topics.json' with {type:'json'};

const sha=s=>createHash('sha256').update(s).digest('hex');
const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const python=win?'python':'python3';
const before='sys global-settings {\n    hostname private.invalid\n}\n';
const after='ltm profile dns Common/dns { }\n';
const ref={name:'F5BIGIP1',modules:'apm,asm,ltm',disposableCopy:true,boot:sha('boot'),saved:sha('saved'),
 running:sha(before+after),target:sha('target'),config:sha('config'),point:sha('point')};
const cases=[
 ['app','sys application service','qa_app','template none','strict-updates'],
 ['dos','security dos profile','qa_dos','description qa','application']
];
const stamp='2024-02-29:23:59:57';
const dosFields=['app-service','creation-time','creation-user','description','last-modified-time','modify-user'];
const dosBody=['app-service none','creation-time '+stamp,'creation-user synthetic_login','description qa',
 'last-modified-time '+stamp,'modify-user synthetic_login'].join('\n    ');
function appPair(prefix){
 const service=`sys application service ${prefix}qa_app.app/qa_app {
    device-group none
    inherited-devicegroup true
    inherited-traffic-group true
    lists none
    metadata none
    strict-updates disabled
    tables none
    traffic-group ${prefix}traffic-group-1
    variables none
}
`;
 const folder=`sys folder ${prefix}qa_app.app {
    app-service /Common/qa_app.app/qa_app
    device-group none
    inherited-devicegroup true
    inherited-traffic-group true
    traffic-group ${prefix}traffic-group-1
}
`;
 return {service,folder};
}
// Keep all synthetic data out of the Bash parser as literal hex bytes.
// Git Bash can otherwise normalize CRLF in the script before execution.
const quote=s=>"$'"+Buffer.from(s).toString('hex').replace(/../g,x=>'\\x'+x)+"'";
function shell(program,ok=true){
 // Windows Python does not provide pwd. Use the same synthetic login on
 // every platform without exposing the local account to the assertions.
 const text=program.replaceAll('/usr/bin/python -E -S -B -c',python+' -E -S -B -c')
  .replaceAll('import datetime,os,pwd','import datetime')
  .replaceAll('pwd.getpwuid(os.geteuid()).pw_name','"synthetic_login"');
 const res=spawnSync(bash,['--noprofile','--norc'],{
  input:text,env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},encoding:'utf8',timeout:40000});
 assert.ifError(res.error);
 assert.doesNotMatch(res.stderr+res.stdout,/private|invalid|qa_|secret|Common|synthetic_login|2024-02|[a-f0-9]{64}/i);
 assert.equal(res.stderr,'');
 if(ok)assert.equal(res.status,0);
 else {assert.notEqual(res.status,0);assert.equal(res.stdout,'')}
 return res.stdout;
}
test('only the two existing fixtures on a known combined disposable copy have diagnostic programs',()=>{
 for(const [family] of cases){
  const script=detachedDiagnosticProgram(ref,family);
  assert.equal(script.match(/tmsh -q -c 'cd \/; list recursive'/g)?.length,1);
  assert.equal(script.match(/^same_copy \|\| exit/gm)?.length,2);
  if(family==='dos'){
   assert.ok(script.includes('pwd.getpwuid(os.geteuid()).pw_name'));
   assert.ok(detachedInventory(family).includes('pwd.getpwuid(os.geteuid()).pw_name'));
  }
  for(const code of [script,detachedInventory(family)])assert.doesNotMatch(code,/\b(create|modify(?!-user\b)|delete|submit|save|load|commit|restore)\b/);
  for(const key of Object.keys(ref))assert.throws(()=>detachedDiagnosticProgram({...ref,[key]:undefined},family));
  for(const patch of [{name:'other'},{modules:'asm,ltm'},{disposableCopy:false},{boot:ref.boot+'\n'}])
   assert.throws(()=>detachedDiagnosticProgram({...ref,...patch},family));
  assert.throws(()=>detachedInventory(family,'other'));
 }
 for(const wrong of ['cache','__proto__',null,'dos\n','app;cmd',{}]){
  assert.throws(()=>detachedInventory(wrong));
  assert.throws(()=>detachedDiagnosticProgram(ref,wrong));
 }
});
for(const [family,kind,name,body,other] of cases){
 const object=kind+' /Common/'+name;
 const legacy=kind+' Common/'+name+' {\n    '+(family==='dos'?dosBody:body)+'\n}\n';
 const globalPair=appPair('Common/'),localPair=appPair('');
 const stanza=family==='app'?globalPair.service+globalPair.folder:legacy;
 const local=family==='app'?localPair.service+localPair.folder:stanza.replace(' Common/',' ');
 const property=family==='app'?'lists none':body;
 const base=before+after;
 const post=before+stanza+after;
 const fixture=[
  'object='+quote(object),'running='+ref.running,'status=0',
  'tmsh(){',
  ' [[ $# == 3 && $1 == -q && $2 == -c ]] || return 88',
  ' case "$3" in',
  "  'cd /; list recursive') printf '%s' \"$root\" ;;",
  "  'cd /Common; list "+(family==='app'?'recursive':kind)+"') printf '%s' \"$scoped\" ;;",
  '  *) return 89 ;;',
  ' esac',
  ' return "$status"',
  '}',
  detachedInventory(family)
 ];
 test(family+' checks both views and matches the unrelated byte stream exactly',{skip},()=>{
  const lines=[...fixture,'root='+quote(base),'scoped=','empty_objects || exit 1',
   'root='+quote(post),'scoped='+quote(local),'retained_object && owned || exit 2',
   'empty_objects && exit 3','owned extra && exit 4','retained_object extra && exit 5',
   'status=1','owned && exit 6','retained_object && exit 7',
   'root='+quote(base),'scoped=','empty_objects && exit 8','status=0'];
  for(const bad of [local,local.replace(name,name.toUpperCase()),local.replace(name,name+'.app/'+name),
   local.replace(property,'description secret'),local+local,local+'warning\n']){
   lines.push('scoped='+quote(bad),'empty_objects && exit 9');
   if(bad!==local)lines.push('retained_object && exit 10');
  }
  lines.push('scoped=');
  for(const bad of [post,base.replace('private','different'),'sys folder Common/'+name+'.app { }\n'+base,
   base+'ltm virtual Common/shop {\n    app-service Common/'+name+'\n}\n']){
   lines.push('root='+quote(bad),'empty_objects && exit 11');
  }
  lines.push('root='+quote(post),'object=other','owned && exit 12','exit 0');
  assert.equal(shell(lines.join('\n')),'');
 });
 test(family+' rejects generated, referenced, extra, malformed and partially read state',{skip},()=>{
  const lines=[...fixture,'scoped='+quote(local)];
  for(const bad of [base,stanza,post+stanza,post+'sys folder Common/'+name+'.app { }\n',
   post.replace(property,property+'\n    '+other+' secret'),post.replace('    '+property,'   '+property),
   post.replace(name,name.toUpperCase()),post.replace(name,name+'.app/'+name),post.replace(property,'description changed'),
   post.replace('private','other'),post.replace('hostname',' hostname'),post.slice(0,-1),post+'\n',post.replace('\n','\r\n'),
   after+stanza+before,post.replace(' {\n',' {\n    description "secret\n'),post.replace('}\n',''),
   before+'sys db other {\n    value "\n'+stanza+'outside"\n}\n'+after]){
   lines.push('root='+quote(bad),'owned && exit '+lines.length);
  }
  lines.push('root='+quote(post),'running='+sha(post),'owned && exit 2','exit 0');
  assert.equal(shell(lines.join('\n')),'');
 });
 if(family==='app')test('application service and folder match both recursive views with no other owned bytes',{skip},()=>{
  const middle='sys db another {\n    value "unrelated"\n}\n';
  const remainder=before+middle+after;
  const measured=before+globalPair.service+middle+globalPair.folder+after;
  const references='ltm virtual Common/shop {\n    app-service /Common/qa_app.app/qa_app\n}\n';
  const lines=[...fixture,'running='+sha(remainder),'root='+quote(remainder),'scoped='+quote(middle),'empty_objects || exit 1',
   'root='+quote(measured),'scoped='+quote(localPair.service+middle+localPair.folder),'retained_object && owned || exit 2',
   'root='+quote(measured.replace('unrelated','sibling')),'owned && exit 3',
   'running='+sha(remainder+references),'root='+quote(measured+references),'owned && exit 4',
   'root='+quote(remainder+references),'empty_objects && exit 5',
   'running='+ref.running,'root='+quote(post),'scoped='+quote(local+references),'retained_object && exit 6'];
  function malformed({service,folder},prefix){
   const both=service+folder;
   return [service,folder,folder+service,service+service+folder,service+folder+folder,
    service.replace('lists none','template none')+folder,
    service.replace('strict-updates disabled','strict-updates enabled')+folder,
    service.replace('inherited-devicegroup true','inherited-device-group true')+folder,
    service.replace('    metadata none\n','')+folder,
    service.replace('    tables none','    tables none\n    template none')+folder,
    service+folder.replace('app-service /Common/','app-service Common/'),
    service+folder.replace('device-group none','device-group other'),
    service+folder.replace('inherited-traffic-group true','inherited-traffic-group false'),
    both.replace('traffic-group '+prefix+'traffic-group-1','traffic-group other'),
    service+folder.replace('traffic-group '+prefix+'traffic-group-1','traffic-group other'),
    both.replace('qa_app.app/qa_app','qa_app'),both.replace('qa_app.app','qa_app.APP')];
  }
  for(const bad of [...malformed(globalPair,'Common/'),local,legacy]){
   lines.push('root='+quote(before+bad+after),'owned && exit 7');
  }
  for(const bad of [...malformed(localPair,''),stanza,legacy.replace(' Common/',' ')]){
   lines.push('scoped='+quote(bad),'retained_object && exit 8');
  }
  lines.push('exit 0');
  assert.equal(shell(lines.join('\n')),'');
 });
 if(family==='dos')test('DoS requires exactly the measured eight lines, effective user and identical calendar-valid times in both views',{skip},()=>{
  const later='2026-01-01:00:00:00';
  const lines=[...fixture,'scoped='+quote(local),'root='+quote(post),'retained_object && owned || exit 1',
   'root='+quote(post.replaceAll(stamp,later)),'owned && exit 2',
   'scoped='+quote(local.replaceAll(stamp,later)),'retained_object && owned || exit 3',
   'root='+quote(post),'owned && exit 4'];
  for(const bad of [
   stanza.replace(dosBody,body),stanza.replace('app-service none','app-service owner'),
   stanza.replace('creation-user synthetic_login','creation-user another'),
   stanza.replace('modify-user synthetic_login','modify-user another'),
   stanza.replaceAll('synthetic_login','another'),stanza.replace(stamp,later),
   stanza.replace('creation-user synthetic_login\n    description qa','description qa\n    creation-user synthetic_login'),
   stanza.replace('description qa','description qa\n    metadata none'),
   ...['2023-02-29:23:59:57','2024-00-10:00:00:00','2024-02-29:24:00:00','2024-02-29:23:59:60',
    '0000-01-01:00:00:00','2024-2-29:00:00:00','2024-02-29T23:59:57'].map(value=>stanza.replaceAll(stamp,value))
  ]){
   lines.push('scoped='+quote(bad.replace(' Common/',' ')),'retained_object && exit 5',
    'scoped='+quote(local),'root='+quote(before+bad+after),'owned && exit 6');
  }
  lines.push('exit 0');
  assert.equal(shell(lines.join('\n')),'');
 });
 function diagnostic(raw,ok=true,status=0){
  const script=[
   'sha256sum(){ if [[ $1 = /proc/sys/kernel/random/boot_id ]];then echo '+ref.boot+
    ';else if [[ $# == 0 ]];then cat >/dev/null;fi; echo '+ref.saved+';fi; }',
   "timeout(){ [[ \"$*\" == '-k 1 30 tmsh -q -c cd /; list recursive' ]] || return 91; printf '%s' "+quote(raw)+'; return '+status+'; }',
   detachedDiagnosticProgram(ref,family)
  ].join('\n');
  const line=shell(script,ok);
  if(ok)return parseDetachedDiagnostic(family,line.trimEnd());
 }
 test(family+' diagnostics reveal flags and known top-level names only',{skip},()=>{
  const post=before+legacy+after;
  const field=body.split(' ')[0];
  const fields=family==='dos'?dosFields:[field];
  assert.deepEqual(diagnostic(post),{present:true,fieldMatches:true,exact:true,folder:false,nested:false,
   related:false,remainderMatches:true,fields});
  if(family==='dos'){
   assert.equal(diagnostic(post.replace(stamp,'2025-02-29:23:59:57')).exact,false);
   assert.equal(diagnostic(post.replaceAll('synthetic_login','another')).exact,false);
   assert.throws(()=>parseDetachedDiagnostic(family,'DETACHED107 dos 1 1 1 0 0 0 1 description'));
  }
  const extra=post.replace(body,body+'\n    '+other+' {\n        '+field+' secret\n    }\n    private-unknown secret');
  assert.deepEqual(diagnostic(extra),{present:true,fieldMatches:true,exact:false,folder:false,nested:false,
   related:false,remainderMatches:true,fields:[...fields,other].sort()});
  const nested=post.replace(name,name+'.app/'+name)+'sys folder Common/'+name+'.app { }\n';
  assert.deepEqual(diagnostic(nested),{present:false,fieldMatches:false,exact:false,folder:true,nested:true,
   related:true,remainderMatches:false,fields:[]});
  diagnostic(post+'warning\n',false);
  diagnostic(post,false,1);
 });
 test(family+' parser rejects unmeasured fields, bad flags, repeats and contradictions',()=>{
  const prefix='DETACHED107 '+family+' ';
  const known=Object.keys(data.topics[kind]).sort();
  assert.deepEqual(parseDetachedDiagnostic(family,prefix+'1 0 0 0 0 0 0 '+known.join(' ')).fields,known);
  for(const bad of ['1 1 1 0 0 0 1','1 1 1 0 0 0 1 secret','0 0 0 0 0 0 1 '+other,'1 0 0 0 0 0 0 '+other+' '+other,
   '1 0 0 0 0 0 1 '+known.at(-1)+' '+known[0],'1 0 0 1 0 0 1','1 0 0 0 0 0 2','0 0 0 0 0 0 0\n','1 0 0 0 1'])
   assert.throws(()=>parseDetachedDiagnostic(family,prefix+bad));
 });
}
