// Fixture integrity and isolation only. None of these assertions substitute
// for a paired validation result or an observed committed rollback.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {editVectors} from '../public/rc91-edit-vectors.mjs';

const rows=editVectors();
const byId=new Map(rows.map(r=>[r.id,r.commands]));
const start=byId.get('service-forward');
const pin='41d33daecd397c1707f54b79ad408790f827ed1247bc543e58dd99bb436d4704';
const initial=['ltm node /Common/qa_backend_a','ltm node /Common/qa_backend_b','ltm pool /Common/qa_origin','ltm virtual /Common/qa_vip'];

test('the fixed edit catalog is pinned, immutable and cannot accept a custom transaction',()=>{
 assert.equal(createHash('sha256').update(JSON.stringify(rows)).digest('hex'),pin);
 assert.deepEqual(editVectors(),rows);
 assert.throws(()=>editVectors(undefined));
 assert.throws(()=>editVectors(['custom']));
 assert.ok(Object.isFrozen(rows));
 assert.equal(rows.length,44);
 assert.equal(byId.size,rows.length);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,rows.length);
 for(const row of rows){
  assert.deepEqual(Object.keys(row),['id','commands']);
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.commands));
  assert.match(row.id,/^[a-z]+(?:-[a-z]+)*$/);
  assert.ok(row.commands.length>=4&&row.commands.length<=10);
 }
});

test('each transaction owns its entire write set with a fixed documentation-only service',()=>{
 assert.equal(start.length,4);
 for(const [i,obj] of initial.entries())assert.ok(start[i].startsWith('create '+obj+' '));
 assert.deepEqual(start.join(' ').match(/\b(?:\d+\.){3}\d+\b/g),['192.0.2.81','192.0.2.82','198.51.100.101']);
 for(const {id,commands} of rows){
  assert.deepEqual(commands.slice(0,4),start,id);
  const created=new Set();
  for(const [i,command] of commands.entries()){
   assert.doesNotMatch(command,/[\r\n]|(?:^| )(?:cli|sys|run|save|load|transaction|submit|all-properties)(?: |$)/);
   const m=/^(create|modify|delete) (ltm (?:node|pool|virtual) \/Common\/qa_[a-z_]+)(?: ([a-zA-Z0-9._:/{} -]{1,700}))?$/.exec(command);
   assert.ok(m,id);
   const [,verb,object,args]=m;
   let depth=0;
   for(const brace of command.match(/[{}]/g)??[]){
    depth+=brace==='{'?1:-1;
    assert.ok(depth>=0,id);
   }
   assert.equal(depth,0,id);
   if(i>=4)assert.doesNotMatch(command,/\b(?:\d+\.){3}\d+\b| (?:address|destination) /);
   if(verb==='create'){
    assert.ok(args&&!created.has(object));
    if(i>=4){
     assert.equal(i,4);
     assert.match(id,/^switch-(?:forward|reverse|wrong)$/);
     assert.equal(object,'ltm pool /Common/qa_alternate');
    }
    created.add(object);
   }else{
    assert.ok(created.has(object),command);
    if(verb==='delete'){
     assert.equal(args,undefined);
     created.delete(object);
    }else assert.ok(args);
   }
  }
  if(id.endsWith('-cleanup'))assert.equal(created.size,0);
  else if(id==='switch-forward')assert.deepEqual([...created],[...initial,'ltm pool /Common/qa_alternate']);
  else assert.deepEqual([...created],initial);
 }
});

test('each reverse pair shares its forward edit and restores explicit settings in the fixture',()=>{
 const pool='modify '+initial[2]+' ',vip='modify '+initial[3]+' ';
 const first='/Common/qa_backend_a:8080 { priority-group 10 ratio 2 }';
 const second='/Common/qa_backend_b:8080 { priority-group 5 ratio 1 }';
 const tcp='/Common/tcp { context all } /Common/http { context all }';
 assert.ok(start[0].endsWith(' connection-limit 100'));
 assert.ok(start[2].includes('members add { '+first+' '+second+' } monitor /Common/http '));
 assert.ok(start[3].endsWith('ip-protocol tcp pool /Common/qa_origin profiles add { '+tcp+' } source-address-translation { type automap }'));
 const inverses={
  priority:[pool+'members modify { /Common/qa_backend_b:8080 { priority-group 5 } }'],
  ratio:[pool+'members modify { /Common/qa_backend_b:8080 { ratio 1 } }'],
  monitor:[pool+'monitor /Common/http'],
  limit:['modify '+initial[0]+' connection-limit 100'],
  add:[pool+'members delete { /Common/qa_backend_b:8081 }'],
  remove:[pool+'members add { '+second+' }'],
  replace:[pool+'members replace-all-with { '+first+' '+second+' }'],
  protocol:[vip+'ip-protocol tcp profiles replace-all-with { '+tcp+' }'],
  profile:[vip+'profiles replace-all-with { '+tcp+' }'],
  snat:[vip+'source-address-translation { type automap }'],
  switch:[vip+'pool /Common/qa_origin','delete ltm pool /Common/qa_alternate']
 };
 for(const [name,undo] of Object.entries(inverses)){
  const forward=byId.get(name+'-forward'),wrong=byId.get(name+'-wrong');
  assert.equal(forward.length,name==='switch'?6:5);
  assert.deepEqual(byId.get(name+'-reverse'),[...forward,...undo]);
  assert.deepEqual(wrong.slice(0,forward.length),forward);
  assert.equal(wrong.length,forward.length+1);
  assert.notDeepEqual(wrong.slice(forward.length),undo);
 }
 const cleanup=initial.toReversed().map(obj=>'delete '+obj);
 assert.deepEqual(byId.get('service-cleanup'),[...start,...cleanup]);
 assert.deepEqual(byId.get('priority-cleanup'),[...byId.get('priority-reverse'),...cleanup]);
 for(const id of ['priority-missing-member','ratio-zero','monitor-missing','add-duplicate','protocol-only','profile-only','snat-missing','switch-missing']){
  assert.equal(byId.get(id).length,5);
 }
});
