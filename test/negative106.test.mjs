// Structural and synthetic transcript tests only, never guest execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {negativeScope,negativeProgram,compareNegative} from './negative106.mjs';
import {hash} from '../lib/live-verify.mjs';
import {dependencyCases,tagCase} from './qa106-fixtures.mjs';

test('negative trials have one fixed validate-only PTY, explicit discard and inventory equality',()=>{
 const scopes=['win32','linux','docker'].map(negativeScope);
 assert.equal(new Set(scopes).size,3);
 assert.equal(negativeScope('other'),null);
 const ref={boot:'a'.repeat(64),saved:'b'.repeat(64),modules:'asm,ltm'};
 const script=negativeProgram(ref);
 assert.deepEqual([...script.matchAll(/^trial (\d+) /gm)].map(m=>Number(m[1])),[0,1,2,3,4,5,6,7,8,9]);
 assert.match(script,/submit cli transaction validate-only/);
 assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|commit_plan|commit_priority/);
 assert.match(script,/delete cli transaction/);
 assert.ok(script.includes('[[ "$before" = "$after" ]] && unchanged'));
 assert.throws(()=>negativeProgram({...ref,saved:'bad'}));
 assert.throws(()=>negativeProgram({...ref,modules:'ltm'}));
});

test('synthetic transcript rejects diagnostic ambiguity and requires a passing remedy',()=>{
 const rejected={digest:hash(dependencyCases[0].change),rust:'FAIL',wasm:'FAIL',
  findings:['UNRESOLVED'],guard:'RUST_UNRESOLVED',constraint:null};
 const message='0 REJECTED 01020036:3';
 assert.equal(compareNegative(0,rejected,message).code,'01020036:3');
 for(const line of ['0 CLEAN','1 REJECTED 01020036:3','0 REJECTED 01020036:4','0 SUBMIT','0 REJECTED',message+' 01070061:3'])
  assert.throws(()=>compareNegative(0,rejected,line));
 for(const patch of [{findings:[]},{wasm:'PASS'},{guard:'READY'},{digest:'0'.repeat(64)}])
  assert.throws(()=>compareNegative(0,{...rejected,...patch},message));
 const ok={digest:hash(dependencyCases[0].remedy),rust:'PASS',wasm:'PASS',guard:'READY',findings:[],constraint:null};
 assert.equal(compareNegative(1,ok,'1 CLEAN').mcpd,'ACCEPTED');
 assert.throws(()=>compareNegative(1,{...ok,guard:'ROLLBACK_BLOCK'},'1 CLEAN'));
 const tag={...ok,digest:hash(tagCase.change),constraint:'VLAN_BATCH_RECOVERY',guard:'ROLLBACK_BLOCK'};
 assert.equal(compareNegative(6,tag,'6 CLEAN').mcpd,'ACCEPTED');
 assert.throws(()=>compareNegative(6,{...tag,guard:'READY'},'6 CLEAN'));
 const pair={...rejected,digest:hash(tagCase.combined),findings:['VLAN_BATCH_RECOVERY'],guard:'PAIR'};
 assert.equal(compareNegative(7,pair,'7 REJECTED 01070061:3').mcpd,'MCPD_REJECTED');
 assert.throws(()=>compareNegative(7,pair,'7 REJECTED 01020036:3'));
});
