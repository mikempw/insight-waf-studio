// Test input only. No transport, authorization, arbitrary declarations or live claims.
// Fixture 44 remains a negative control. Never replace that recorded observation.
import {createHash} from 'node:crypto';
import {asm34} from './rc34-asm.mjs';
import {explicitCreate,explicitDelete} from './attended-waf-explicit.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const check=value=>{if(!value)throw Error('WAF_SPLIT_SCOPE')};
const source='7f79c00b46c9c71c5bda55c85d7c90b06652edced49b90aee77aa56f7631bcbb';
export const splitWafScope='76f5fd7b370050468c38e1c4c3c48ee051c63794cfb9f5f4e90e20af4748cc4c';

export function splitWaf107(){
 check(arguments.length===0);
 const version='17.5.1.6',build='0.0.25',modules='asm,ltm';
 const fixture=asm34[12];
 check(fixture.sha256===source&&hash(fixture.text)===source);
 const lines=fixture.text.split('\n');
 const declaration=lines.splice(1,1)[0]+'\n';
 check('create '+declaration.trimEnd().replace(' { ',' ').slice(0,-2)===explicitCreate);
 const change=lines.join('\n');
 // Undo the six LTM objects first. The detached policy must still exist
 // and match the original transparent export before its separate removal.
 const rollback=[
  'delete ltm virtual /Common/qa_service','delete ltm policy /Common/qa_enforce',
  'delete ltm pool /Common/qa_pool','delete ltm profile server-ssl /Common/qa_guard_tls',
  'delete ltm node /Common/qa_a','delete ltm node /Common/qa_b'
 ].join('\n');
 check(hash(JSON.stringify([version,build,modules,source,explicitCreate,explicitDelete,change,rollback]))===splitWafScope);
 const base='sys global-settings { hostname lab.example.invalid }\n';
 return Object.freeze({fixture:44,source,scope:splitWafScope,version,build,modules,
  requested:Object.freeze({blockingMode:'disabled',enforcementMode:'transparent'}),
  detached:Object.freeze({mode:'transaction',base,change:explicitCreate,rollback:explicitDelete,declaration}),
  service:Object.freeze({mode:'merge',base:base+declaration,change,rollback}),
  status:'CANDIDATE_ONLY',liveTargetChecked:false,rollbackVerified:false,
  trafficVerified:false,productionApproved:false,deploymentEnabled:false});
}
