import {createHash} from 'node:crypto';
const digest=text=>createHash('sha256').update(text).digest('hex');
// A single synthetic node operation for the trusted transport and wizard mocks.
// Keep the object, reverse journal, coverage and report mirrors consistent.
export function transactionEvidence(base,change,script,decision='READY_FOR_REVIEW'){
 const [action,module,kind,path]=change.split(/\s+/);
 const object=[module,kind,path].join(' ');
 const net={object,action:action==='create'?'create':'update'};
 const gate={required:true,source:'generated',status:'VERIFIED',verified:true};
 const common={mode:'transaction',strict:true,status:'PASS',forward_status:'PASS',baseline_objects:1,finding_count:0};
 const target='17.5.1.6';
 return {...common,target_version:target,native_verified:false,applied:false,cancelled:false,
  network_objects:0,findings:[],staged_count:1,changes:[net],
  coverage:{scope:'change_and_dependencies',clear:1,in_scope:1,indexed_only:0,gap_count:0,gaps:[],percent:100,truncated:false},
  steps:[{step:1,line:1,action,object,status:'STAGED'}],
  change_report:{...common,schema:'bigip-offline/change-review-v1',target,decision,coverage_gaps:0,net_changes:1,
   changes:[{...net}],rollback:{gate:{...gate},journal:'PASS',manual:'NOT_REQUESTED',generated:'PASS',residual_count:null},
   sha256:{baseline:digest(base),proposal:digest(change),rollback:digest(script),network:null}},
  rollback_gate:gate,manual_rollback:{status:'NOT_REQUESTED'},
  generated_rollback:{matches_baseline:true,status:'PASS',command_count:1,script,native_verified:false},
  rollback:{status:'PASS',matches_baseline:true,residual_objects:[],
   steps:[{undo_step:1,object,action:action==='create'?'delete':'restore'}]}};
}
