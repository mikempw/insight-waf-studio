import test from 'node:test';
import assert from 'node:assert/strict';
import evidence from './rc42-enforcement.json' with {type:'json'};
import {checkEnforcement} from './rc42-enforcement.mjs';
import {layer} from './rc29-afm-layers.mjs';

test('recorded staged and enforced route-domain policy isolates one client while WAF and DNS remain active',()=>{
 assert.equal(evidence.stages,layer(4).create.length);
 assert.equal(evidence.mode,4);
 assert.equal(evidence.restored,true);
 assert.equal(evidence.proposalVerified,false);
 assert.deepEqual(evidence.provisioned,['afm','asm','gtm','ltm']);
 assert.equal(checkEnforcement(evidence.samples).sample,'MATCHING_ENFORCEMENT');
});
