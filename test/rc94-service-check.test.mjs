import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {serviceScript,parseService} from './rc94-service-check.mjs';
import {sha} from '../lib/rc88-saved-config.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';

test('paired service validation stages only fixed transactions and discards them',()=>{
 assert.ok(isInspection('servicecheck94'));
 const call=JSON.parse(request88('servicecheck-rc94').trim().split('\n').at(-1));
 assert.deepEqual(call.params,{name:'bigip_lab_servicecheck_rc94',arguments:{}});
 const script=serviceScript();
 assert.equal(sha(script),'efbfa960ae38e58c1f70a3c66f550a8a9a150790098c87354b4f1d00409599a8');
 assert.match(script,/submit cli transaction validate-only/);
 assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|tmsh -q -c "\$/);
 assert.deepEqual(script.split('\n').filter(s=>s.startsWith('check_service ')).map(s=>s.split("'").length),[17,19,21,37]);
 if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
});
test('mixed outcomes, truncated replies and wire format confusion cannot imply a pass',()=>{
 const frame='PTY x\nCLEAN\nREJECTED 01071008:3\nINCONCLUSIVE\nCLEAN\n';
 assert.deepEqual(parseService(frame,'x'),[['setup','VALIDATED_DISCARDED'],['changed','REJECTED 01071008:3'],
  ['inverse','INCONCLUSIVE'],['cleanup','VALIDATED_DISCARDED']]);
 for(const raw of [frame.slice(0,-1),frame+'CLEAN\n',frame.replace('PTY x','PTY y'),frame.replace('CLEAN','VALIDATED_DISCARDED'),frame.replace(':3',':4')])
  assert.throws(()=>parseService(raw,'x'));
});
