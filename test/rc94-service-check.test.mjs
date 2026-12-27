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

import {verifyServiceCheck} from './rc94-service-check.mjs';
import {measured} from '../scripts/rc93-volume-review.mjs';
import {readFileSync} from 'node:fs';
import {priorityBaseline} from '../public/rc91-priority-vectors.mjs';
import {priority} from './rc32-live.mjs';
import {change,undo,controllerUndo} from './rc49-service.mjs';
import {inspect} from './rc91-transaction-replay.mjs';

test('replay the fixed service check on both enrolled profiles and test inverse drift offline',async()=>{
 // Preserve the controller's service field order to reconstruct the exact wire digest.
 const {volumes,reports,provisioned,licenseVerified,independentApprovalRequired,...common}=measured();
 const raw=readFileSync(new URL('rc94-ve-service-check.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(sha(raw),'fbfc1ea082ac8d65b96a9ea60c28cd10154cd55084c2f6f49bec7ffa85e323ac');
 const {delta,sha256}=JSON.parse(raw);
 const r=verifyServiceCheck({...common,independentApprovalRequired,...delta});
 assert.equal(sha(JSON.stringify(r)),sha256);
 assert.equal(r.rollbackVerified,false);
 assert.equal(r.serviceRecoveryVerified,false);
 assert.deepEqual(r.ssl,['VALIDATED_DISCARDED','VALIDATED_DISCARDED']);
 const setup=priority.map(line=>line.replace(/ tag 329[01] /,' '));
 const changed=[...setup,change],inverse=[...changed,undo];
 const binding=sha(JSON.stringify([setup,changed,inverse,[...inverse,...controllerUndo]]));
 for(const b of r.service){
  assert.equal(b.digest,binding);
  assert.deepEqual(b.rows.map(row=>row[1]),Array(4).fill('VALIDATED_DISCARDED'));
 }
 for(const patch of [{service:r.service.slice().reverse()},{ssl:[]},{rollbackVerified:true},
   {reentryAuthorized:true},{deploymentEnabled:true},{serviceRecoveryVerified:true}])
  assert.throws(()=>verifyServiceCheck({...r,...patch}));
 const base=priorityBaseline(setup);
 const generated=await inspect(base,change);
 assert.equal(generated.generated_rollback.script,undo+'\n');
 for(const [before,rollback,restores] of [[base,undo,true],[base,undo.replace('group 5','group 10'),false],
   [base.replace('group 5','group 7'),undo,false]]){
  const result=await inspect(before,change,rollback);
  assert.equal(result.status,restores?'PASS':'FAIL');
  assert.equal(result.rollback_gate.verified,restores);
  assert.equal(result.manual_rollback.matches_baseline,restores);
 }
});
