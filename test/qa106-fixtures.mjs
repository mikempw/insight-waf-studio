// QA proposals only. Start each example on the settled isolated priority
// service with no studio_trial_* objects and no /Common/qa_isolated VLAN.
// Always use current device inventory, never the file-free editor model
// which would assume that the deliberately omitted references exist.
import {serviceBatch} from './wizard-ltm-qualification.mjs';
import {networkBatches} from './wizard-network-qualification.mjs';
import {profileBatch} from './wizard-profile-qualification.mjs';

const [node,pool,vip]=serviceBatch.split('\n');
const [vlan,,self]=networkBatches[0].split('\n');
const [client,,,tls]=profileBatch.split('\n');
const batch=(...lines)=>lines.join('\n');

// Stage 3. Submit only to validate-only and discard. Require an MCPD
// diagnostic, unchanged state and an accepted correction. A transport
// failure, unsupported editor operation or syntax error is inconclusive.
export const dependencyCases=Object.freeze([
 Object.freeze({id:'missing-pool',change:vip,remedy:batch(pool,vip)}),
 Object.freeze({id:'missing-client-profile',change:tls,remedy:batch(client,tls)}),
 Object.freeze({id:'missing-vlan',change:self,remedy:batch(vlan,self)})
]);

// The same isolated pair as the recorded 17.5.1.6 control. Check that tag
// 3290 is free. The forward edit and combined recovery are separate trials.
// Never install the fixed tag. Only the combined pair should be rejected.
const automatic='create net vlan /Common/qa_isolated';
const fixed=automatic+' tag 3290';
const undo='delete net vlan /Common/qa_isolated';
export const tagCase=Object.freeze({
 id:'explicit-tag-recovery',change:fixed,undo,combined:batch(fixed,undo),
 code:'01070061',remedy:automatic,remedyCombined:batch(automatic,undo)
});

// Review the node, then apply the unrelated VLAN in a separate attended
// journal on the same reserved VE. The stale node receipt must fail before
// dispatch. Restore the VLAN using its verified receipt, confirm baseline
// and obtain a fresh review. The remedy never reuses the old receipt.
export const driftCase=Object.freeze({
 id:'unrelated-vlan-drift',change:node,intervening:vlan,remedy:node
});

// Stage 4. Keep the sentinel HTTP path unchanged. The only new reference
// substitutes the new pool for the sentinel pool on the TLS listener.
// The inverse must remove the listener before its pool and client profile
// and the self IP before its VLAN. Derive it from the actual inventory.
const linked=tls.replace(' pool /Common/qa_origin ',' pool /Common/studio_trial_pool ');
if(linked===tls)throw Error('Unexpected TLS fixture');
export const mixedBatch=batch(vlan,self,pool,client,linked);
