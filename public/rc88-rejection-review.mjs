// Suggestions apply only to the exact historical lab inputs. Keep the strict
// result, risk gate and undo requirement intact for the original and any edit.
import data from './rc88-full-data.mjs';
import {fullLookup,matrixLookup} from './rc88-full-lookup.mjs';
import {links,alternatives} from './rc88-rejection-data.mjs';

const held={blocked:true,eligible:false,rollbackVerified:false,nativeVerified:false,deploymentEnabled:false};
const titles={
 MCPD_REJECTED:'MCPD rejected the lab declaration',
 SYNTAX_REJECTED:'The lab parser rejected the syntax',
 INPUT_REJECTED:'The lab rejected the input',
 APM_LOG_WARNING:'Both VEs warned about access logging',
 MONITOR_WARNING:'Both VEs warned about monitor timing'
};
function paired(query){
 const row=fullLookup(query);
 if(!row||row.conflict)return null;
 const i=data.profiles.indexOf(query.modules)===0?1:0;
 const peer=fullLookup({...query,modules:data.profiles[i],baselineSha256:data.baselines[i]});
 if(!peer||peer.conflict||row.native!==peer.native||row.template!==peer.template||
    row.codes.join()!==peer.codes.join())return null;
 return row;
}

// The caller supplies the verified offline report fields from forecast.inspect.
// A warning is not an acceptance and a template is not a credential match.
export function rejectionReview(input){
 try{
  const {version,build,modules,proposalSha256,baselineSha256,status,findings}=input;
  if(!['FAIL','REVIEW'].includes(status)||!Array.isArray(findings)||!Object.hasOwn(links,proposalSha256))return null;
  const query={version,build,modules,proposalSha256,baselineSha256};
  const archived=paired(query);
  if(archived?.strict!=='REVIEW')return null;
  // Keep the paired remedy when the current model makes a historical
  // review a strict failure. The current findings must still match exactly.
  const row=matrixLookup(query);
  if(!row||row.strict!==status||!Object.hasOwn(titles,row.native)||
     row.warnings.length!==findings.length||row.warnings.some((c,i)=>findings[i]!==c))return null;
  const [reason,target]=links[proposalSha256];
  let correction=null,action=reason;
  if(target===null){
   action+=' The AFM example was checked in a discarded transaction only. Verify the list and rule order in a provisioned sandbox.';
  }else{
   const altQuery={...query,proposalSha256:target};
   const evidence=paired(altQuery),alternative=matrixLookup(altQuery);
   // The pair proves historical acceptance. The editor replays the current
   // strict engine, so bind its verdict without inheriting rollback permission.
   if(evidence?.native!=='ACCEPTED'||alternative?.native!==evidence.native||
      alternative.template!==evidence.template||alternative.conflict)return null;
   if(alternative.template){
    action+=' Both VEs used temporary LDAP credentials. Bind the actual credential securely in a sandbox and check the final declaration again.';
   }else{
    if(row.template||!alternative.exact||!Object.hasOwn(alternatives,target))return null;
    correction=Object.freeze({...held,kind:'LAB_ALTERNATIVE',sha256:target,text:alternatives[target],
     strict:alternative.strict,recordedAt:alternative.recordedAt});
    action+=' Both VEs accepted a lab alternative. It may change service behavior. Compare it with your intent and recheck the change and rollback.';
   }
  }
  return Object.freeze({...held,kind:row.decision,native:row.native,codes:row.codes,
   title:row.template?'LDAP template rejection with temporary credentials':titles[row.native],
   action,correction});
 }catch{return null}
}
