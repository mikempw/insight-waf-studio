import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {batches,prefixScript} from './rc60-prefix.mjs';
import {dual,dualTls,dualUndo} from './rc29-network.mjs';
import {isInspection} from './rc57-authority.mjs';
import evidence from './rc60-live.json' with {type:'json'};

test('each fixed service prefix has an inverse in dependency order',()=>{
 const all=batches();
 assert.equal(all.length,18);
 for(let i=0;i<9;i++){
  const forward=all[i*2],combined=all[i*2+1];
  const expected=(i===8?dualTls:dual).slice(0,Math.min(i+1,8));
  assert.deepEqual(forward,expected.map(s=>s.replace(/ tag 329[01] /,' ')));
  const deletes=forward.map(s=>'delete '+s.split(' ').slice(1,4).join(' '));
  assert.equal(combined.length,forward.length*2);
  assert.deepEqual(combined,[...forward,...dualUndo.filter(s=>deletes.includes(s))]);
 }
 assert.equal(isInspection('prefix60'),true);
 assert.equal(isInspection('prefix60-write'),false);
 assert.doesNotMatch(prefixScript(''),/submit cli transaction|tmsh -q (create|modify|delete)/);
});

test('pinned MCPD controls distinguish validation from runtime recovery on each profile',()=>{
 const suite=createHash('sha256').update(JSON.stringify(batches())).digest('hex');
 assert.deepEqual(evidence.map(e=>e.modules).sort(),['apm,ltm','asm,ltm']);
 for(const row of evidence)assert.deepEqual(row,{
  result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:row.modules,
  risk:['REVIEW','REVIEW'],explicitTag:'TAG_01070061',suite,forward:9,combined:9,
  unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false
 });
});
