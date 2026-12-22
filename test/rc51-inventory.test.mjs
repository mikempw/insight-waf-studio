import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';

test('VE inventory diagnostics localize drift without printing object names or data',()=>{
 const script=fileURLToPath(new URL('./rc51-inventory.py',import.meta.url));
 const run=input=>spawnSync(process.platform==='win32'?'python':'python3',[script],{input,encoding:'utf8'});
 const input='ltm node Common/fixture {\n    address 192.0.2.1\n}\nltm pool Common/fixture { }\n';
 const first=run(input),second=run(input.replace('192.0.2.1','192.0.2.2'));
 for(const r of [first,second]){
  assert.equal(r.status,0);
  assert.match(r.stdout.trim(),/^[a-f0-9]{64}\r?\nltm node [a-f0-9]{64}\r?\nltm pool [a-f0-9]{64}$/);
 }
 const [a,b]=[first,second].map(r=>r.stdout.trim().split(/\r?\n/));
 assert.equal(a[0],createHash('sha256').update(input).digest('hex'));
 assert.notEqual(a[0],b[0]);
 assert.notEqual(a[1],b[1]);
 assert.equal(a[2],b[2]);
 const capture=value=>run('sys file ssl-key Common/example {\n    passphrase '+value+'\n    revision 1\n}\n').stdout.trim().split(/\r?\n/);
 const initial=capture('placeholder1'),next=capture('placeholder2');
 assert.match(initial[2],/^diagnostic-only [a-f0-9]{64}$/);
 assert.equal(initial[2],next[2]);
 assert.notEqual(initial[0],next[0]);
 assert.notEqual(initial[1],next[1]);
 assert.ok(!initial.join('').includes('placeholder'));
 assert.notEqual(initial[2],capture('placeholder2\n    mode different')[2]);
 for(const invalid of ['',input.trim(),'invalid\n']){
  const r=run(invalid);
  assert.notEqual(r.status,0);
  assert.equal(r.stdout,'');
 }
});
