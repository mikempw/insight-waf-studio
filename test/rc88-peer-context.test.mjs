import test from 'node:test';
import assert from 'node:assert/strict';
import index from '../public/rc88-mcpd-index.mjs';
import {otherFindings} from '../public/rc88-forecast.mjs';

test('withhold the current declaration and offer negative examples only for matching diagnostics and lab context',()=>{
 const tally={};
 for(const [version,build,modules,proposalSha256,baselineSha256,template,native,status,,findings] of index.rows){
  if(template||!status||status==='PASS')continue;
  const input={version,build,modules,proposalSha256,baselineSha256,status,findings};
  const peers=otherFindings(input);
  if(!peers)continue;
  assert.ok(peers.rejected>0);
  assert.equal(peers.total,peers.accepted+peers.rejected+peers.warnings);
  for(const patch of [{version:'17.5.1.5'},{build:'0.0.26'},{modules:'ltm'},
   {baselineSha256:'0'.repeat(64)},{status:'PASS'},{findings:['ROLLBACK_REQUIRED']}]){
   assert.equal(otherFindings({...input,...patch}),null);
  }
  const key=native.endsWith('_REJECTED')?'rejected':'other';
  tally[key]=(tally[key]??0)+1;
  if(key==='other')assert.ok(peers.accepted>0,'opaque inputs have mixed outcomes');
  assert.ok(!('decision' in peers));
 }
 assert.deepEqual(tally,{rejected:264,other:9});
});
