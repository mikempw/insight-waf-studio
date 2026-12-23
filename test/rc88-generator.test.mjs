import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {generateMerge,modeledBaseline,replayConfig,replayProfile} from '../public/merge-generator.mjs';
import index,{lookupMcpd} from '../public/rc88-mcpd-index.mjs';
import {readFileSync} from 'node:fs';

const sha=s=>createHash('sha256').update(s).digest('hex');
test('all 18 modeled choices reproduce the exact synthetic baseline used by the recorded replay',()=>{
 assert.equal(new Set(index.rows.map(r=>r[2])).size,18);
 assert.equal(modeledBaseline(replayProfile),replayConfig);
 for(const [,,profile,,digest] of index.rows)if(digest)assert.equal(sha(modeledBaseline(profile)),digest);
});

const defaults={kind:'service',prefix:'qa',first:'192.0.2.81',second:'192.0.2.82',vip:'198.51.100.92'};
test('default generators reproduce archived bytes and edits lose the archived label',()=>{
 for(const kind of ['service','node','dns','missing']){
  const proposal=generateMerge({...defaults,kind,first:kind==='node'?'192.0.2.37':defaults.first});
  const query={version:'17.5.1.6',build:'0.0.25',modules:replayProfile,
   proposalSha256:sha(proposal),baselineSha256:sha(replayConfig)};
  const record=lookupMcpd(query);
  assert.equal(record.exact,true);
  assert.equal(record.decision,kind==='missing'?'REJECTED':'ACCEPTED');
  if(kind==='missing')assert.deepEqual(record.codes,['01020036']);
  assert.equal(lookupMcpd({...query,proposalSha256:sha(proposal+' ')}),null);
 }
 for(const args of [{kind:'unknown'},{prefix:'../../name'},{prefix:'qa }'},{prefix:'a'.repeat(41)},
  {prefix:'qa\n'},{first:'01.2.3.4'},{first:defaults.vip},{vip:defaults.second},{second:'192.0.2.256'}])
  assert.throws(()=>generateMerge({...defaults,...args}));
});
test('verifier identifiers are unique and deployment serves every generator asset',()=>{
 const html=readFileSync('public/index.html','utf8');
 const ids=Array.from(html.matchAll(/\sid="([^"]+)"/g),m=>m[1]);
 assert.equal(new Set(ids).size,ids.length);
 const server=readFileSync('server.mjs','utf8');
 for(const name of ['rc88-forecast','merge-generator','rc88-ltm-examples','rc88-mcpd-index'])
  assert.ok(server.includes("'"+name+".mjs'"));
});
