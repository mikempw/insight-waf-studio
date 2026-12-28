// Synthetic guest inventory only. The survey supplies exact proposal
// bytes, never a claim of applied state or live rollback.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {gtmRow,gtmUndo,gtmReadback,gtmQualify} from '../lib/gtm-model106.mjs';
import {operations} from '../public/dns-operations.mjs';
import {vectors} from './module106-survey.mjs';

const command=task=>{
 const op=operations.find(o=>o.task===task);
 return op.compile(op);
};
const [dc,pool,wide]=['Data center','DNS pool','Wide IP'].map(task=>gtmRow(command(task)));
const levels=['afm','asm','avr','gtm','ltm'].map(m=>'sys provision '+m+' {\n    level nominal\n}\n').join('')+
 'sys provision apm { level none }\n';
const data='gtm datacenter Common/studio_east {\n    description East\n}\n';
const fallback='gtm pool a Common/studio_dns_pool {\n    fallback-ip 192.0.2.81\n    load-balancing-mode fallback-ip\n}\n';
const record='gtm wideip a Common/shop.example.invalid {\n    pools {\n        Common/studio_dns_pool {\n            order 0\n        }\n    }\n}\n';
const marker=row=>'# studio-gtm '+row.kind+' COMPLETE\n';
const raw=(row,objects='')=>levels+objects+marker(row);
const undo=row=>'delete '+row.key;
const cases=[[dc,'datacenter','',data],[pool,'gtm-pool','',fallback],[wide,'wide-ip',fallback,record]];

for(const [row,id,prior,added] of cases){
 test(id+' models one exact create, readback and inverse for the isolated profile',()=>{
  const [,_forward,_inverse]=vectors().find(([key])=>key===id);
  assert.deepEqual(_forward,row===wide?[pool.command,row.command]:[row.command]);
  assert.deepEqual(_inverse,row===wide?[undo(wide),undo(pool)]:[undo(row)]);
  assert.equal(row.extension,true);
  assert.equal(row.family,'gtm');
  assert.equal(row.key,row.kind+' '+row.object);
  const before=raw(row,prior),after=raw(row,prior+added);
  assert.deepEqual(gtmQualify([row],before),[undo(row)]);
  assert.equal(gtmUndo(row,undo(row)),true);
  assert.equal(gtmReadback(row,after,undo(row)),true);
  assert.equal(gtmReadback(row,after.replaceAll('Common/','/Common/').replaceAll('\n','\r\n'),undo(row)),true);
  assert.throws(()=>gtmQualify([row],after),/GTM_EXISTS/);
  assert.throws(()=>gtmReadback(row,before,undo(row)),/GTM_READBACK/);
  for(const value of [undo(row)+'\n',undo(row)+' extra','delete '+row.kind+' /Common/foreign',undefined]){
   assert.equal(gtmUndo(row,value),false);
   assert.throws(()=>gtmReadback(row,after,value),/GTM_INVERSE/);
  }
 });
 test(id+' rejects ambiguous proposals, projections, profiles and unmodeled properties',()=>{
  const before=raw(row,prior),after=raw(row,prior+added);
  for(const change of [row.command+' extra',row.command+'\n',row.command.replace('Common','Other'),row.command+'; quit',
   row.command.replace('create ','create  '),row.command.replace('/Common/','/Common/../')])assert.equal(gtmRow(change),null);
  for(const patch of [{object:'/Common/other'},{family:'ltm'},{extension:false},{create:false},{value:'different'}]){
   const forged={...row,...patch};
   assert.equal(gtmUndo(forged,undo(row)),false);
   assert.throws(()=>gtmQualify([forged],before),/GTM_ROW/);
   assert.throws(()=>gtmReadback(forged,after,undo(row)),/GTM_ROW/);
  }
  for(const text of [levels,before.replace(marker(row),''),before+marker(row),before.replace('COMPLETE','FAILED'),
   before.replace('afm','pem'),before.replace('level none','level nominal'),before.replace('nominal','minimum'),
   before.replace('gtm {','ltm {'),before.replace('gtm {','dns {'),levels+before,raw(row,prior+'sys ntp { }\n')])
   assert.throws(()=>gtmQualify([row],text));
  for(const text of [added+added,added.slice(0,-2),added.replace('Common/','Tenant/'),added.replace('Common/','Common/other'),
   added.replace(/}\n$/,'    unknown true\n}\n'),added.replace(' {',' { } #')])
   assert.throws(()=>gtmReadback(row,raw(row,prior+text),undo(row)));
 });
}
test('wide IP requires one already retained, typed A pool and releases its dependency first',()=>{
 assert.equal(gtmRow(command('DNS listener')),null);
 assert.equal(gtmRow(command('DNS profile')),null);
 assert.equal(gtmRow(pool.command.replace('studio_dns_pool','recursive')),null);
 assert.throws(()=>gtmQualify([pool,wide],raw(pool)),/GTM_SINGLE_OPERATION/);
 assert.throws(()=>gtmQualify([wide],raw(wide)),/GTM_DEPENDENCY/);
 assert.throws(()=>gtmQualify([pool],raw(wide)),/GTM_NAMESPACE/);
 const reordered='gtm pool a /Common/studio_dns_pool { load-balancing-mode fallback-ip fallback-ip 192.0.2.81 }\n';
 assert.deepEqual(gtmQualify([wide],raw(wide,reordered)),[undo(wide)]);
 assert.equal(gtmReadback(pool,raw(pool,reordered),undo(pool)),true);
 for(const bad of [fallback+fallback,fallback.replace('gtm pool a','gtm pool aaaa'),fallback.replace('studio_dns_pool','other'),
  fallback.replace('fallback-ip 192.0.2.81',''),fallback.replace('192.0.2.81','127.0.0.1'),fallback.replace('192.0.2.81','192.0.2.256'),
  fallback.replace('mode fallback-ip','mode round-robin'),fallback.replace('fallback-ip 192.0.2.81','members { } fallback-ip 192.0.2.81')]){
  assert.throws(()=>gtmQualify([wide],raw(wide,bad)));
  assert.throws(()=>gtmReadback(wide,raw(wide,bad+record),undo(wide)));
 }
 for(const bad of [record.replace('order 0','order 1'),record.replace('order 0','order 0 order 0'),
  record.replace('studio_dns_pool','other'),record.replace('order 0','order 0 ratio 1')])
  assert.throws(()=>gtmReadback(wide,raw(wide,fallback+bad),undo(wide)));
 assert.throws(()=>gtmReadback(pool,raw(pool,fallback+record),undo(pool)));
 assert.throws(()=>gtmReadback(pool,raw(pool,fallback.replace('.81','.82')),undo(pool)));
 assert.throws(()=>gtmReadback(dc,raw(dc,data.replace('East','West')),undo(dc)));
});

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const read=path=>readFileSync(new URL('../'+path,import.meta.url),'utf8').replaceAll('\r\n','\n');
const helper=read('lib/gtm-inventory106.sh');
const stub=`
tmsh(){
 [[ $# = 3 && $1 = -q && $2 = -c ]] || return 95
 [[ -z \${LC_ALL+x} ]] || return 94
 if [[ -n $warning ]];then printf '%s\n' "$warning" >&2; fi
 case "$3" in
  'cd /Common; list gtm datacenter') printf '%s' "$full_dc";;
  'cd /Common; list gtm pool a') printf '%s' "$full_pool";;
  'cd /Common; list gtm wideip a') printf '%s' "$full_wide";;
  *) return 96;;
 esac
 [[ "$3" != "$fail_at" ]]
}
gtm_inventory "$query" "$name"
`;
function run(input,params){
 const r=spawnSync(bash,['--noprofile','--norc','-s'],{input,encoding:'utf8',timeout:30000,
  windowsHide:true,env:{...process.env,...params}});
 assert.ifError(r.error);
 assert.equal(r.stderr,'');
 return r;
}
function capture(row,options={},bad=false){
 const r=run(helper+'\n'+stub,{LC_ALL:'C',query:row.kind,name:row.object,warning:'',fail_at:'',full_dc:'',full_pool:'',full_wide:'',...options});
 if(bad){
  assert.notEqual(r.status,0);
  assert.equal(r.stdout,'');
 }else{
  assert.equal(r.status,0);
  return levels+r.stdout;
 }
}
test('real projection function accepts only complete fixed reads and supports a pool stack',{skip},()=>{
 const local=text=>text.replaceAll('Common/','');
 for(const [row,before,after] of [
  [dc,{}, {full_dc:local(data)}],
  [pool,{}, {full_pool:local(fallback)}],
  [wide,{full_pool:local(fallback)}, {full_pool:local(fallback),full_wide:local(record)}]
 ]){
  const [inverse]=gtmQualify([row],capture(row,before));
  assert.equal(gtmReadback(row,capture(row,after),inverse),true);
 }
});
test('a missing query, unrelated object, malformed body or incomplete projection emits nothing',{skip},()=>{
 for(const [row,params] of [
  [dc,{name:'other'}],[pool,{query:'gtm listener'}],[pool,{warning:'do_not_export'}],
  [wide,{name:'/Common/fake-.example.invalid',full_pool:fallback}],[pool,{name:'/Common/recursive'}],
  [dc,{full_dc:data+data}],[dc,{full_dc:data.replace('East','East unknown')}],
  [pool,{fail_at:'cd /Common; list gtm pool a'}],[pool,{fail_at:'cd /Common; list gtm wideip a',full_pool:fallback}],
  [pool,{full_pool:fallback,full_wide:record}],[wide,{}],[wide,{full_pool:fallback+fallback}],
  [wide,{full_pool:fallback,full_wide:record.replace('order 0','order 1')}]
 ])capture(row,params,true);
});
test('the real guest untouched digest binds the fallback pool during a Wide IP edit',{skip},()=>{
 const guest=read('lib/plan-guest.sh'),start=guest.indexOf('\nother(){'),end=guest.indexOf('\nexpected=$first',start);
 const digest=read('offline/src/probe.sh').split('\n').find(s=>s.startsWith('digest()'));
 assert.ok(start>=0&&end>start&&digest);
 const script=['set -o pipefail',digest,read('lib/plan-domain.sh'),read('lib/plan-times.sh'),guest.slice(start,end),`
 tmsh(){
  [[ $# = 3 && $1 = -q && $2 = -c && $3 = 'cd /; list recursive' ]] || return 92
  printf '%s' "$lines"
 }
 format=2
 interface_refs=''
 lines=$prior
 untouched=$(other original) || exit 1
 lines=$post
 untouched_after || exit 2
 lines=$changed
 if untouched_after;then exit 3;fi
 `].join('\n');
 const result=run(script,{keys:wide.key,extension_kind:wide.kind,extension_name:wide.object,
  prior:fallback,post:fallback+record,changed:fallback.replace('.81','.82')+record});
 assert.equal(result.status,0);
});
