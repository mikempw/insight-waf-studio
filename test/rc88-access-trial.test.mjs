import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawnSync} from 'node:child_process';
import {isInspection} from './rc57-authority.mjs';
import {failureLabel,checkPrerequisites} from './rc88-access-trial.mjs';
import prior from './rc88-live.json' with {type:'json'};

test('the access trial requires positive readback for all three noncredential families',()=>{
 const [primary,secondary]=prior.settings.listings;
 assert.throws(()=>checkPrerequisites(primary));
 checkPrerequisites(secondary);
 for(const family of ['apm profile access','apm resource webtop','apm url-filter']){
  for(const outcome of ['HIDDEN','UNKNOWN','UNRECOGNIZED']){
   const input=structuredClone(secondary);
   input.namespaces[family]=outcome;
   assert.throws(()=>checkPrerequisites(input));
  }
 }
 assert.ok(isInspection('access88'));
 assert.ok(!isInspection('access88-write'));
});
test('invalid input never starts an inspection or discloses transport diagnostics',()=>{
 const name='bigip_lab_access_rc88';
 const input=[['initialize',{protocolVersion:'2025-11-25'}],['notifications/initialized',{}],['tools/list',{}],
  ['tools/call',{name,arguments:{command:'unsafe input'}}]].map(([method,params],id)=>JSON.stringify({jsonrpc:'2.0',id,method,params})).join('\n')+'\n';
 const p=spawnSync(process.execPath,['test/ve-protocol.mjs','root','192.0.2.1','/nonexistent','access-rc88@192.0.2.1'],
  {encoding:'utf8',input,timeout:8000});
 assert.equal(p.status,0);
 const frames=p.stdout.trimEnd().split('\n').map(line=>JSON.parse(line));
 assert.equal(frames.length,2);
 assert.deepEqual(frames[1].result.tools.map(t=>[t.name,t.inputSchema]),[[name,{type:'object',properties:{},additionalProperties:false}]]);
 assert.doesNotMatch(p.stderr,/started|unsafe input/);
 for(const allowed of ['Access typed/combined STAGE unconfirmed. Preserve both holds.',
  'Access FILTER unavailable. Preserve both holds.'])assert.equal(failureLabel(Error(allowed)),allowed);
 for(const other of ['Access FILTER secret unavailable. Preserve both holds.','Access typed/combined SECRET unconfirmed. Preserve both holds.','secret'])
  assert.equal(failureLabel(Error(other)),'Access validation unconfirmed. Preserve both holds.');
});
