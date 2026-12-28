// Synthetic Bash fixtures only. The local shell always replaces tmsh with
// a function, never connects to a host and never writes a configuration.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {settingsRow,settingsQualify,settingsReadback} from '../lib/settings-model106.mjs';
import {operations} from '../public/system-operations.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'requires Bash';
const helper=readFileSync(new URL('../lib/settings-inventory106.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const stub=`set +o pipefail
tmsh(){
 if [[ $# == 3 && $1 == -q && $2 == -c && $3 == 'cd /; list recursive' ]];then
  printf '%s' "$full"
  [[ $failAt != full ]]
 elif [[ $* == "-q list $request" && -n $request ]];then
  printf '%s' "$scoped"
  [[ $failAt != scoped ]]
 else return 97;fi
}
`;
const dns='sys dns',url='sys url-db download-schedule urldb',stats='analytics global-settings';
const rawUrl='sys url-db download-schedule Common/urldb';
const query=new Map([[dns,'sys dns name-servers'],[url,'sys url-db download-schedule urldb status'],
 [stats,'analytics global-settings offbox-protocol offbox-tcp-addresses offbox-tcp-port']]);
const block=(name,body)=>name+' {\n    '+body.replaceAll('\n','\n    ')+'\n}\n';
const empty=name=>name+' { }\n';
const levels='sys provision ltm { level nominal }\nsys provision asm { level nominal }\n';
const surround=text=>'ltm pool Common/other {\n    description do_not_export\n}\n'+text+'sys db demo { }\n';
function run(kind,full,scoped,options={}){
 const env={...process.env,target:kind,object:kind,request:query.get(kind)??'',full,scoped,failAt:'',...options};
 const r=spawnSync(bash,['--noprofile','--norc','-c',stub+'\n'+helper+'\nsettings_inventory "$target" "$object"'],{
  encoding:'utf8',timeout:15000,windowsHide:true,env
 });
 assert.ifError(r.error);
 assert.equal(r.stderr,'');
 assert.doesNotMatch(r.stdout,/do_not_export/);
 return r;
}
function capture(kind,raw,scoped,shape){
 const {status,stdout}=run(kind,surround(raw),scoped);
 assert.equal(status,0);
 assert.ok(stdout.startsWith('# studio-recursive '+kind+' '+shape+'\n'));
 return levels+stdout;
}
function hold(...args){
 const r=run(...args);
 assert.notEqual(r.status,0);
 assert.equal(r.stdout,'');
}

for(const [name,rawName,original,after] of [
 [dns,dns,'name-servers none','name-servers { 192.0.2.18 }'],
 [url,rawUrl,'status true','status false'],
 [stats,stats,'offbox-protocol none\noffbox-tcp-addresses none\noffbox-tcp-port 0',
   'offbox-tcp-port 514\noffbox-protocol tcp\noffbox-tcp-addresses { 192.0.2.18 }']
])test(name+' returns only the checked fields and independently observed physical shape',{skip},()=>{
 const op=operations.find(entry=>entry.kind===name);
 const row=settingsRow(op.compile(op));
 const base=capture(name,empty(rawName),block(name,original),'EMPTY');
 const post=capture(name,block(rawName,after),block(name,after),'NONEMPTY');
 const [undo]=settingsQualify([row],base);
 assert.equal(settingsReadback(row,post,undo),true);
 hold(name,empty(rawName),block(name,after));
 hold(name,block(rawName,after),block(name,original));
 hold(name,'',block(name,original));
});

test('one DNS address survives multiline formatting and supplies the exact prior inverse',{skip},()=>{
 const base=capture(dns,block(dns,'name-servers {\n    192.0.2.19\n}'),block(dns,'name-servers { 192.0.2.19 }'),'NONEMPTY');
 const row=settingsRow('modify sys dns name-servers replace-all-with { 192.0.2.18 }');
 assert.deepEqual(settingsQualify([row],base),['modify sys dns name-servers replace-all-with { 192.0.2.19 }']);
 for(const input of ['192.0.2.19 192.0.2.20','192.0.2.019','192.0.2.999','2001:db8::1','127.0.0.1']){
  const line=block(dns,'name-servers { '+input+' }');
  hold(dns,line,line);
 }
});

test('only the recursive DNS block may include a single exact top-level DHCP description',{skip},()=>{
 const description='description configured-by-dhcp',prior='name-servers { 192.0.2.19 }',next='name-servers { 192.0.2.18 }';
 const scoped=block(dns,prior);
 const base=capture(dns,block(dns,description+'\n'+prior),scoped,'NONEMPTY');
 const post=capture(dns,block(dns,next+'\n'+description),block(dns,next),'NONEMPTY');
 assert.doesNotMatch(base+post,/description|configured-by-dhcp/);
 const row=settingsRow('modify sys dns name-servers replace-all-with { 192.0.2.18 }');
 const [undo]=settingsQualify([row],base);
 assert.equal(undo,'modify sys dns name-servers replace-all-with { 192.0.2.19 }');
 assert.equal(settingsReadback(row,post,undo),true);
 for(const text of [description,description+' '+prior,description+'\n'+description+'\n'+prior,
  'description custom\n'+prior,description+' extra\n'+prior,'    '+description+'\n'+prior,
  'name-servers {\n'+description+'\n    192.0.2.19\n}',description+'\n'+prior+'\nsearch example'])
  hold(dns,block(dns,text),scoped);
 hold(dns,block(dns,description+'\n'+prior),block(dns,next));
 hold(dns,scoped,block(dns,description+'\n'+prior));
 hold(url,block(rawUrl,description+'\nstatus true'),block(url,'status true'));
});

test('ambiguity, malformed or unexpected output and incomplete projections never leak data',{skip},()=>{
 const none=block(dns,'name-servers none');
 const unexpected=block(dns,'name-servers none\ninclude do_not_export');
 for(const full of [none+none,none+empty(dns),block('ltm rule Common/example','sys dns { }'),unexpected,
  none.slice(0,-2),none+'Warning: do_not_export\n',block(dns,'name-servers none\nname-servers none')])
  hold(dns,full,none);
 for(const scoped of [none+none,unexpected,empty(dns),'',none+'do_not_export\n',none.slice(0,-2)])
  hold(dns,empty(dns),scoped);
 hold(url,empty(rawUrl)+empty(url),block(url,'status true'));
 hold(url,empty('sys url-db download-schedule Tenant/urldb'),block(url,'status true'));
 hold(url,empty(rawUrl),block(rawUrl,'status true'));
 hold(stats,empty(stats),block(stats,'offbox-protocol none\noffbox-tcp-port 0'));
});

test('the two reads fail closed even with complete-looking output and pipefail off in the caller',{skip},()=>{
 const full=empty(dns),scoped=block(dns,'name-servers none');
 for(const failAt of ['full','scoped'])hold(dns,full,scoped,{failAt});
 hold(dns,full,scoped,{object:'sys ntp'});
 hold('sys dns; quit',full,scoped);
});
