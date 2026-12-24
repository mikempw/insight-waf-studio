// Advisory forward outcome only. The original worker owns rollback and risk.
export function bindPrediction(tx,candidate){
 const report=tx?.change_report;
 if(tx?.strict!==true||tx.mode!=='merge'||tx.target_version!=='17.5.1.6'||tx.native_verified!==false||
    candidate?.schema!=='studio/merge-prediction-v1'||candidate.version!==tx.target_version||
    candidate.build!=='0.0.25'||candidate.strict!==tx.status||candidate.nativeVerified!==false||
    candidate.eligible!==false||candidate.deploymentEnabled!==false||
    !/^[a-f0-9]{64}$/.test(candidate.baseline)||!/^[a-f0-9]{64}$/.test(candidate.proposal)||
    candidate.baseline!==report?.sha256?.baseline||candidate.proposal!==report.sha256.proposal||
    report.sha256.network!==null||tx.network_objects!==0||tx.status!=='REVIEW'||tx.rollback_gate?.verified!==false||
    !Array.isArray(tx.findings)||JSON.stringify(candidate.findings)!==JSON.stringify(tx.findings.map(f=>f.code)))return null;
 const {prediction,code,action}=candidate.result??{};
 if(!['WARNING_RISK','REJECTION_RISK','ACCEPTANCE_POSSIBLE','UNKNOWN'].includes(prediction)||
    typeof action!=='string'||!action.trim()||typeof code!=='string'||!code.trim())return null;
 return Object.freeze({prediction,code,action,source:'RUST_MODEL',blocked:true,
  eligible:false,nativeVerified:false,rollbackVerified:false,deploymentEnabled:false});
}

export async function nativePrediction(tx,base,change){
 if(tx?.status!=='REVIEW'||tx.target_version!=='17.5.1.6')return null;
 const candidate=await new Promise(resolve=>{
  const worker=new Worker('/rc88-native-worker.js');
  const finish=value=>{clearTimeout(timeout);worker.terminate();resolve(value)};
  const timeout=setTimeout(()=>finish(null),90000);
  worker.onmessage=e=>finish(e.data);
  worker.onerror=()=>finish(null);
  worker.postMessage({base,change,target:tx.target_version});
 });
 return bindPrediction(tx,candidate);
}
