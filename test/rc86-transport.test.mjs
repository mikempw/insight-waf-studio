import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {parseCorpus,selectCases} from './ve-corpus.mjs';

const scope='rc86-asm';
const tool='bigip_lab_merge_rc86_asm';
const hash=text=>createHash('sha256').update(text).digest('hex');

test('RC86 pins every declaration to one ordered ASM and LTM validation suite',()=>{
 const fixtures=selectCases(scope);
 assert.equal(fixtures.length,69);
 assert.equal(new Set(fixtures.map(f=>f.sha256)).size,fixtures.length);
 assert.equal(hash(JSON.stringify(fixtures)),'00432cb6da8f1456f3e511e081f7bba3337bea4991509a7ac43e7fee3a462d91');
 for(const [i,f] of fixtures.entries()){
  assert.equal(f.index,i);
  assert.equal(hash(f.text),f.sha256);
  assert.doesNotMatch(f.text,/['\r\0]|@EPHEMERAL@/);
 }
 assert.throws(()=>selectCases('rc86-apm'));
 // Synthetic transport transcript only. Deliberately preserve one rejection.
 const rows=fixtures.map((f,i)=>f.sha256+(i?' 0 ACCEPTED':' 1 MCPD_REJECTED 01070061'));
 const encode=lines=>[...lines,'UNCHANGED'].join('\n');
 const transcript=encode(rows);
 const result=parseCorpus(transcript,scope);
 assert.deepEqual(result.provisioned,['asm','ltm']);
 assert.equal(result.version,'17.5.1.6');
 assert.equal(result.build,'0.0.25');
 assert.equal(result.proposalVerified,false);
 assert.equal(result.unchanged,true);
 assert.equal(result.mode,'verify-merge');
 assert.deepEqual(result.rows.map(r=>r.sha256),fixtures.map(f=>f.sha256));
 assert.equal(result.rows[0].status,'MCPD_REJECTED');
 assert.deepEqual(result.rows[0].codes,['01070061']);
 for(const invalid of [encode(rows.slice(1)),encode(rows.toReversed()),encode(rows.with(1,rows[0])),
   transcript.replace('UNCHANGED','CHANGED'),transcript.replace('0 ACCEPTED','1 ACCEPTED')]){
   assert.throws(()=>parseCorpus(invalid,scope));
 }
});

// Only discovery and malformed input. No valid tool call or transport channel.
test('RC86 advertises only the fixed inspection and does not accept customer arguments',()=>{
 const host='192.0.2.1';
 const input=[
  {id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},
  {method:'notifications/initialized'},
  {id:2,method:'tools/list'},
  {id:3,method:'tools/call',params:{name:tool,arguments:{text:'untrusted'}}}
 ].map(request=>JSON.stringify({jsonrpc:'2.0',...request})+'\n').join('');
 const run=scope=>spawnSync(process.execPath,
  ['test/ve-protocol.mjs','root',host,'/not-configured',scope+'@'+host],
  {input,encoding:'utf8',timeout:15000});
 const result=run('merge-rc86-asm');
 assert.equal(result.status,0,result.stderr);
 const replies=result.stdout.trim().split('\n').map(line=>JSON.parse(line));
 assert.deepEqual(replies.map(r=>r.id),[1,2]);
 assert.deepEqual(replies[1].result.tools.map(t=>t.name),[tool]);
 assert.deepEqual(replies[1].result.tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false});
 assert.doesNotMatch(result.stderr,/started/);
 assert.notEqual(run('merge-rc86-apm').status,0);
});
