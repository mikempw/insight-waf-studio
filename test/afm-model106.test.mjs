// In-memory fixtures only. No SSH, controller enrollment or appliance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {operations} from '../public/afm-operations.mjs';
import {afmRow,afmUndo,afmQualify,afmReadback} from '../lib/afm-model106.mjs';

const provision=['afm','asm','avr','gtm','ltm'].map(m=>'sys provision '+m+' { level nominal }\n').join('')+
 'sys provision dos { level none }\n';
const markers=['all','defaults','management'].map(s=>'security firewall rule-list /Common/_sys_self_allow_'+s+' { }\n');
const stock=markers.join('');
function stack(names=['qa_addr','qa_rules','qa_guard'],host='192.0.2.17'){
 const rows=operations.slice(0,3).map((op,i)=>afmRow(op.compile({
  object:'/Common/'+names[i],value:i?'/Common/'+names[i-1]:host
 })));
 const bodies=['addresses { '+host+' }',
  'rules { qa_allow { action accept ip-protocol tcp source { address-lists { '+rows[0].object+' } } } }',
  'rules { qa_filter { rule-list '+rows[1].object+' } }'];
 const entries=rows.map((r,i)=>r.key+' { '+bodies[i]+' }\n');
 const projection=(i,count=i)=>'# studio-afm '+rows[i].key+'\n'+stock+entries.slice(0,count).join('');
 const before=i=>provision+projection(i),after=i=>provision+projection(i,i+1);
 return {rows,entries,before,after,projection};
}
const {rows,entries,before,after}=stack();

test('one exact pre-existing chain per review, with typed rollback in reverse sequence',()=>{
 for(const state of [stack(),stack(['staff_net','tcp_in','private_app'],'203.0.113.90')]){
  const undo=[];
  for(const [i,row] of state.rows.entries()){
   assert.deepEqual([row.family,row.module,row.create,row.extension],['afm','afm',true,true]);
   assert.equal(row.key,row.kind+' '+row.object);
   const [command]=afmQualify([row],state.before(i));
   assert.equal(command,'delete '+row.key);
   assert.equal(afmUndo(row,command),true);
   assert.equal(afmReadback(row,state.after(i).replaceAll('\n','\r\n'),command),true);
   assert.throws(()=>afmQualify([row],state.after(i)));
   assert.throws(()=>afmReadback(row,state.before(i),command));
   undo.unshift(command);
  }
  assert.deepEqual(undo,state.rows.map(r=>'delete '+r.key).reverse());
 }
 assert.throws(()=>afmQualify(rows,before(0)),/AFM_SINGLE_OPERATION/);
 assert.throws(()=>afmQualify([],before(0)));
});

test('unsupported tasks, unsafe commands, ambiguous targets and unrelated deletions fail closed',()=>{
 const [a,r,p]=rows;
 for(const change of [a.command+'\n'+r.command,a.command+'; quit',a.command.replace('/Common/','/other/'),
  a.command.replace('192.0.2.17','127.0.0.1'),a.command.replace('192.0.2.17','192.0.2.17/24'),
  r.command.replace('tcp','udp'),r.command.replace('accept','drop'),r.command.replace('qa_allow','qa_other'),
  p.command.replace('qa_filter','qa_reject'),p.command.replace('last','first'),operations[3].compile(operations[3]),
  'delete '+p.key,'modify security firewall global-rules enforced-policy '+p.object,null,{}])
  assert.equal(afmRow(change),null);
 for(const [i,row] of rows.entries()){
  const undo='delete '+row.key;
  for(const bad of [undo+'; quit',undo+' ',undo+'\n',row.command,'delete '+rows[(i+1)%3].key]){
   assert.equal(afmUndo(row,bad),false);
   assert.throws(()=>afmReadback(row,after(i),bad));
  }
  for(const props of [{extension:false},{family:'ltm'},{value:'invalid'},{key:r.key+' extra'},{prior:rows}]){
   const bad={...row,...props};
   assert.throws(()=>afmQualify([bad],before(i)));
   assert.equal(afmUndo(bad,undo),false);
   assert.throws(()=>afmReadback(bad,after(i),undo));
  }
 }
});

test('a missing marker, different provisioning, changed prerequisite or unmodeled sibling blocks the proposal',()=>{
 const base=before(2),undo='delete '+rows[2].key;
 for(const invalid of [base.replace('gtm { level nominal','gtm { level minimum'),base.replace('dos { level none','dos { level nominal'),
  base.replace('sys provision afm { level nominal }\n',''),provision+base,base.replace('avr','apm'),
  base.replace('studio-afm','other'),base.replace('qa_guard','qa_other'),base.replace(markers[0],''),
  base.replace(stock,stock+markers[1]),base.replace('_allow_management','_allow_other'),base.replace('{ }\n','{ rules none }\n'),
  base.replace(entries[0],''),base.replace(entries[1],''),base+entries[1],base+entries[1].replace('qa_rules','qa_more'),
  base.replace('action accept','action reject'),base.replace('source','destination'),base.replace('tcp','udp'),
  base.replace('qa_rules','qa_other'),base.replace('qa_addr','qa_OTHER'),base.replace('192.0.2.17','192.0.2.17 192.0.2.18'),
  base.replace('192.0.2.17','169.254.1.1'),base+'ltm rule /Common/other { }\n',base+'# incomplete\n']){
  assert.throws(()=>afmQualify([rows[2]],invalid));
  assert.throws(()=>afmReadback(rows[2],invalid+entries[2],undo));
 }
 for(const [i,row] of rows.entries()){
  assert.throws(()=>afmReadback(row,after(i)+entries[i],'delete '+row.key));
  assert.throws(()=>afmReadback(row,after(i).replace(entries[i],entries[i].replace(row.value,i?'/Common/other':'192.0.2.2')),'delete '+row.key));
 }
});

const bash=process.platform==='win32'?'C:\\Program Files\\Git\\bin\\bash.exe':'/bin/bash';
const shell=readFileSync(new URL('../lib/afm-inventory106.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
test('the shell projection requires all reads, suppresses built-in contents and cannot invent a prerequisite',{skip:!existsSync(bash)},()=>{
 assert.deepEqual(shell.split('\n').filter(line=>line.includes('tmsh ')).map(line=>line.trim()),
  ['address-list','rule-list','policy'].map(k=>"tmsh -q -c 'cd /; list security firewall "+k+" recursive' &&"));
 const fixture=stack();
 const builtins=stock.replaceAll('/Common/','Common/').replaceAll('{ }','{\n    description sentinel-private\n}');
 const raw=entries.map(line=>line.replaceAll('/Common/','Common/').replace(' { ',' {\n    ').replace(/ }\n$/,'\n}\n'));
 raw[0]=raw[0].replace('192.0.2.17 }','192.0.2.17 { } }');
 const records=[...raw,builtins];
 const script=[shell,
  'tmsh(){ case "$3" in',
  " 'cd /; list security firewall address-list recursive') printf %s \"$a\" ;;",
  " 'cd /; list security firewall rule-list recursive') printf %s \"$stock$r\" ;;",
  " 'cd /; list security firewall policy recursive') [[ $fail = no ]] && printf %s \"$p\" ;;",
  ' *) return 1 ;; esac; }',
  'fail=no',"stock='"+builtins+"'"];
 const expected=[];
 const call=i=>"afm_inventory '"+rows[i].kind+"' '"+rows[i].object+"'";
 for(let n=0;n<=3;n++){
  for(let k=0;k<3;k++)script.push('arp'[k]+"='"+(k<n?records[k]:'')+"'");
  for(const i of [n-1,n].filter(i=>i>=0&&i<3)){
   script.push(call(i)+' || exit 51');
   expected.push(fixture.projection(i,n));
  }
 }
 const invalid=[
  "stock='"+builtins+markers[0]+"'",
  "stock='"+builtins.replace('_allow_all','_allow_other')+"'",
  "a='"+raw[0]+raw[0]+"'",
  "r='"+raw[1].replace('accept','reject')+"'",
  "p='"+raw[2].replace('qa_rules','wrong')+"'",
  'fail=yes'
 ];
 for(const change of invalid)script.push('('+change+'; '+call(2)+') && exit 52');
 script.push(call(2).replace('qa_guard','qa_other')+' && exit 53',
  call(2).replace('qa_guard','bad;quit')+' && exit 54',
  call(2).replace('security firewall policy','security dos profile')+' && exit 55','exit 0');
 const result=spawnSync(bash,['--noprofile','--norc','-s'],{input:script.join('\n')+'\n',encoding:'utf8',timeout:20000});
 assert.equal(result.status,0,result.stderr||result.error?.message);
 assert.equal(result.stdout.replaceAll('\r\n','\n'),expected.join(''));
 assert.doesNotMatch(result.stdout,/sentinel-private/);
});

test('AFM creation allows only the three exact one-host views with no other drift',{skip:!existsSync(bash)},()=>{
 const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8').replaceAll('\r\n','\n');
 const guest=read('lib/plan-guest.sh');
 const digest=read('offline/src/probe.sh').split('\n').find(s=>s.startsWith('digest()'));
 const view=kind=>kind+' Common/qa_addr {\n    addresses {\n        192.0.2.17 { }\n    }\n}\n';
 const [net,afm,shared]=['net address-list','security firewall address-list','security shared-objects address-list'].map(view);
 const all=net+afm+shared;
 const script=['set -o pipefail',digest,read('lib/plan-domain.sh'),read('lib/plan-times.sh'),
  guest.slice(guest.indexOf('\nother(){'),guest.indexOf('\nexpected=$first')), `
  tmsh(){ printf '%s' "$lines"; }
  format=2
  keys='security firewall address-list /Common/qa_addr'
  extension_kind='security firewall address-list'
  extension_name=/Common/qa_addr
  extension_address=192.0.2.17
  original='sys dns { }
'
  lines=$original
  untouched=$(other original) || exit 1
  lines="$original"'${all}'
  untouched_after || exit 2
  if other original >/dev/null;then exit 3;fi
  `,...[net+afm,afm+shared,net+shared,all+net,all.replace('.17 ','.18 '),all.replace('{ }','{ description extra }'),
   all.replace('net address-list Common','net address-list /Common'),all+'sys ntp { }\n'].map(value=>
   'lines="$original"\''+value+"'; if untouched_after;then exit 4;fi")].join('\n');
 const run=spawnSync(bash,['--noprofile','--norc','-s'],{input:script+'\n',encoding:'utf8',timeout:20000});
 assert.equal(run.status,0,run.stderr||run.error?.message);
});
