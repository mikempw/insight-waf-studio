// No device calls. The exact forward and combined proposals were discarded.
// Readback, drift and restoration below use synthetic scoped projections.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {operations} from '../public/platform-operations.mjs';
import {emptyRow,emptyUndo,emptyQualify,emptyReadback,emptyRestored} from '../lib/empty-model106.mjs';
import {vectors} from './extended106-trial.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const levels=id=>'sys provision ltm { level nominal }\nsys provision '+id+' { level nominal }\n';
const cases=[
 ['initial','partition','Partition','auth partition Common { default-route-domain 0 }',
  'auth partition qa_studio { default-route-domain 0 }','role admin'],
 ['corrections','device-group','Device group','cm device-group Common/device_trust_group { }\ncm device-group Common/gtm { }',
  'cm device-group Common/qa_group { type sync-only }','devices { Common/peer { } }'],
 ['corrections','traffic-group','Traffic group','cm traffic-group Common/traffic-group-local-only { }',
  'cm traffic-group Common/qa_group { description qa }','auto-failback enabled']
];

for(const [group,id,task,marker,created,unmodeled] of cases){
 const op=operations.find(o=>o.task===task);
 const command=op.compile(op),row=emptyRow(command),undo='delete '+op.kind+' '+op.object;
 test(task+' matches both validation-only fixtures without claiming an applied change',()=>{
  const list=vectors(group);
  const record=JSON.parse(readFileSync(new URL('../evidence/extended-106-'+group+'.json',import.meta.url),'utf8'));
  assert.equal(record.scope,sha(JSON.stringify(list)));
  assert.deepEqual(list.find(v=>v[0]===id),[id,command,undo]);
  assert.deepEqual(record.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
  for(const result of record.results){
   assert.deepEqual([result.version,result.build,result.status,result.validationOnly,result.productionApproved],
    ['17.5.1.6','0.0.25','DISCARDED',true,false]);
   assert.deepEqual(result.checks.find(c=>c.id===id),{id,forward:'CLEAN',combined:'CLEAN'});
  }
  assert.ok(row.candidateOnly);
  assert.equal(row.task,task);
  assert.equal(op.compile(row),command);
  assert.equal(emptyUndo(row,undo),true);
 });
 for(const module of ['asm','apm'])test(task+' on '+module+' checks a single reversible create and exact post-image',()=>{
  const base=levels(module)+marker+'\n';
  const post=base+created+'\n';
  assert.deepEqual(emptyQualify([row],base),[undo]);
  assert.equal(emptyReadback(row,post,undo),true);
  assert.equal(emptyReadback(row,post,undo,base),true);
  const alternate=post.replaceAll('Common/','/Common/').replaceAll(' { ',' {\n    ').replaceAll(' }','\n}').replaceAll('\n','\r\n');
  assert.equal(emptyReadback(row,alternate,undo,base),true);
  assert.equal(emptyRestored(row,base.replaceAll('\n','\r\n'),base),true);
  assert.throws(()=>emptyReadback(row,base,undo));
  assert.throws(()=>emptyRestored(row,post,base));
  assert.throws(()=>emptyRestored(row,post,post));
  assert.throws(()=>emptyQualify([row],post),/EMPTY_EXISTS/);
  const drift='sys provision afm { level none }\n';
  assert.throws(()=>emptyReadback(row,post+drift,undo,base),/EMPTY_DRIFT/);
  assert.throws(()=>emptyRestored(row,base+drift,base),/EMPTY_DRIFT/);
  const custom=emptyRow(op.compile({...op,object:op.module==='cm'?'/Common/qa_next':'qa_next'}));
  assert.deepEqual(emptyQualify([custom],base),['delete '+custom.key]);
  assert.throws(()=>emptyReadback(custom,post,'delete '+custom.key));
  for(const wrong of [undo+' ',undo+'\n',undo+' extra',command,'delete '+custom.key,undefined]){
   assert.equal(emptyUndo(row,wrong),false);
   assert.throws(()=>emptyReadback(row,post,wrong));
  }
  for(const patch of [{task:'other'},{kind:'other'},{command:'other'},{create:false},{key:custom.key},
   {candidateOnly:false},{value:'none'},{object:custom.object},{extra:true}]){
   const forged={...row,...patch};
   assert.equal(emptyUndo(forged,undo),false);
   assert.throws(()=>emptyQualify([forged],base),/EMPTY_ROW/);
   assert.throws(()=>emptyReadback(forged,post,undo),/EMPTY_ROW/);
  }
 });
 test(task+' rejects hidden or ambiguous names, missing markers and any nonempty settings outside the form',()=>{
  const base=levels('asm')+marker+'\n';
  const object=op.object.split('/').at(-1);
  for(const other of ['',levels('asm'),marker+'\n',base+marker,base+levels('asm'),
   base.replace('level nominal','level minimum'),base+'sys provision apm { level nominal }\n',
   base+created.replace(object,object.toUpperCase()),base+'ltm pool Common/extra { }\n',
   base+'sys folder /qa_studio { }\n',base+'warning\n',base+'sys provision extra {',base+'\0']){
   assert.throws(()=>emptyQualify([row],other));
   assert.throws(()=>emptyReadback(row,other+created,undo));
  }
  for(const changed of [created.replace(' { ',' { '+unmodeled+' '),created.replace(' { ',' { description qa '),
   created.replace(object,object.toUpperCase()),created+'\n'+created,created.slice(0,-1),
   'other object Common/holder { '+created+' }','"'+created+'"',created+' trailing']){
   assert.throws(()=>emptyReadback(row,base+changed,undo));
  }
  for(const attempt of [command.replace('create','modify'),command+'\n',command+'; list',command+' '+unmodeled,
   command.replace(object,'Common'),command.replace(object,'all'),command.replace(/create /,'create  '),null])
   assert.equal(emptyRow(attempt),null);
 });
}

test('templates, populated groups and protected built-ins stay outside the three forms',()=>{
 const partition=emptyRow('create auth partition qa_studio');
 for(const command of [
  'create sys application service /Common/qa_app template none','create auth partition /Common/tenant',
  'create cm device-group /Common/device_trust_group type sync-only',
  'create cm device-group /Common/gtm type sync-only',
  'create cm device-group /Common/GTM type sync-only',
  'create cm device-group /Common/datasync-device-demo-dg type sync-only',
  'create cm device-group /Common/qa_group type sync-failover',
  'create cm traffic-group /Common/traffic-group-1 description qa',
  'create cm traffic-group /Common/traffic-group-local-only description qa',
  'create cm traffic-group /Common/qa_group description other'
 ])assert.equal(emptyRow(command),null);
 const base=levels('asm')+'auth partition Common { default-route-domain 0 }\n';
 for(const rows of [null,[],[partition,partition],{}])assert.throws(()=>emptyQualify(rows,base),/EMPTY_SINGLE_OPERATION/);
 assert.throws(()=>emptyQualify([partition],base.replace('domain 0','domain 1')));
 const verify=stanza=>emptyReadback(partition,base+stanza,'delete '+partition.key,base);
 assert.equal(verify('auth partition qa_studio { }'),true);
 assert.throws(()=>verify('auth partition qa_studio { default-route-domain 42 }'));
});
