// Advisory forward outcome only. The original worker owns rollback and risk.
// Preserve the review-only contract for older callers. A structural pass
// alone must never manufacture a second positive advisory.
export function bindPrediction(tx,candidate){
 const result=bindForward(tx,candidate);
 return result?.prediction==='MODELED_PASS'?null:result;
}

export function bindForward(tx,candidate){
 const report=tx?.change_report,pass=tx?.status==='PASS';
 if(tx?.strict!==true||tx.mode!=='merge'||tx.target_version!=='17.5.1.6'||tx.native_verified!==false||
    candidate?.schema!=='studio/merge-prediction-v1'||candidate.version!==tx.target_version||
    candidate.build!=='0.0.25'||candidate.strict!==tx.status||candidate.nativeVerified!==false||
    candidate.eligible!==false||candidate.deploymentEnabled!==false||
    !/^[a-f0-9]{64}$/.test(candidate.baseline)||!/^[a-f0-9]{64}$/.test(candidate.proposal)||
    candidate.baseline!==report?.sha256?.baseline||candidate.proposal!==report.sha256.proposal||
    report.sha256.network!==null||tx.network_objects!==0||(!pass&&tx.status!=='REVIEW')||tx.rollback_gate?.verified!==pass||
    !Array.isArray(tx.findings)||JSON.stringify(candidate.findings)!==JSON.stringify(tx.findings.map(f=>f.code)))return null;
 const {prediction,code,action}=candidate.result??{};
 if(pass){
  if(tx.forward_status!=='PASS'||report.status!=='PASS'||tx.findings.length!==0||
     report.rollback?.gate?.verified!==true||typeof action!=='string'||!action.trim())return null;
  if(prediction==='MODELED_PASS'&&code==='STRICT_PASS')return Object.freeze({prediction,code,action,
   ...(candidate.result.scope==='GATEWAY_SERVICE'?{scope:'GATEWAY_SERVICE'}:{}),
   source:'RUST_MODEL',blocked:!['REVIEW','READY_FOR_REVIEW'].includes(report.decision),
   eligible:false,nativeVerified:false,rollbackVerified:false,deploymentEnabled:false});
  if(prediction!=='REJECTION_RISK')return null;
 }
 if(!['WARNING_RISK','REJECTION_RISK','ACCEPTANCE_POSSIBLE','UNKNOWN'].includes(prediction)||
    typeof action!=='string'||!action.trim()||typeof code!=='string'||!code.trim())return null;
 return Object.freeze({prediction,code,action,source:'RUST_MODEL',blocked:true,
  eligible:false,nativeVerified:false,rollbackVerified:false,deploymentEnabled:false});
}

export async function nativePrediction(tx,base,change){
 if(!['PASS','REVIEW'].includes(tx?.status)||tx.target_version!=='17.5.1.6')return null;
 const candidate=await new Promise(resolve=>{
  const worker=new Worker('/rc88-native-worker.js');
  const finish=value=>{clearTimeout(timeout);worker.terminate();resolve(value)};
  const timeout=setTimeout(()=>finish(null),90000);
  worker.onmessage=e=>finish(e.data);
  worker.onerror=()=>finish(null);
  worker.postMessage({base,change,target:tx.target_version});
 });
 return bindForward(tx,candidate);
}
