import {createHash} from 'node:crypto';
const digest=text=>createHash('sha256').update(text).digest('hex');
export function transactionEvidence(base,change,script,decision='READY_FOR_REVIEW'){
 return {status:'PASS',forward_status:'PASS',cancelled:false,staged_count:1,changes:[{}],
  change_report:{decision,sha256:{baseline:digest(base),proposal:digest(change),rollback:digest(script)}},
  rollback_gate:{required:true,source:'generated',status:'VERIFIED',verified:true},
  generated_rollback:{matches_baseline:true,status:'PASS',command_count:1,script},
  rollback:{status:'PASS',matches_baseline:true,residual_objects:[]}};
}
