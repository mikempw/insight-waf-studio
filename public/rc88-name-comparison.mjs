// A name-only comparison for the synthetic lab baseline. Never transfer an
// appliance verdict, rollback proof or deployment eligibility to edited inputs.
import {modeledBaseline} from './merge-generator.mjs';
import {fullLookup} from './rc88-full-lookup.mjs';
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(s))),b=>b.toString(16).padStart(2,'0')).join('');

export async function compareNames(base,change,modules,tx){
 // A structural inverse can now pass while the activation threshold
 // remains unsafe. Only retain the explanatory link for this exact risk.
 const capacity=tx?.status==='PASS'&&tx.rollback_gate?.verified===true&&
  tx.change_report?.decision==='BLOCK'&&tx.findings?.length===0&&
  tx.change_report.factors?.some(f=>f.code==='POOL_PRIORITY_CAPACITY'&&f.points===80);
 if(!['asm,ltm','apm,ltm'].includes(modules)||base!==modeledBaseline(modules)||
    tx?.strict!==true||tx.target_version!=='17.5.1.6'||tx.mode!=='merge'||(!capacity&&tx.status!=='REVIEW')||
    tx.native_verified!==false||(!capacity&&tx.rollback_gate?.verified!==false)||tx.network_objects!==0||
    !Array.isArray(tx.findings)||typeof change!=='string'||change.length>65536||
    /['"@#$;\\\r]|\/Common\/qa_|\b(?:script|password|secret|credential|ldap|ilx)\b/i.test(change.replaceAll('"/Common/Log illegal requests"','')))return null;
 // Only a single uniform prefix substitution is allowed. Every other byte
 // including built-in references, address values and object bodies must match.
 const match=change.match(/(?:^| )\/Common\/([A-Za-z][A-Za-z0-9-]{0,24})_[A-Za-z0-9]/m);
 if(!match)return null;
 const token='/Common/'+match[1]+'_';
 const candidate=change.replaceAll(token,'/Common/qa_');
 if(candidate===change||candidate.replaceAll('/Common/qa_',token)!==change)return null;
 const [baselineSha256,original,proposalSha256]=await Promise.all([hash(base),hash(change),hash(candidate)]);
 const sha=tx.change_report?.sha256;
 if(sha?.proposal!==original||sha.baseline!==baselineSha256||sha.network!==null)return null;
 const query={version:tx.target_version,build:'0.0.25',modules,baselineSha256,proposalSha256};
 if(fullLookup({...query,proposalSha256:original}))return null;
 const ref=fullLookup(query);
 if(!ref?.exact||ref.template||ref.strict!=='REVIEW'||ref.native!=='ACCEPTED'||
    JSON.stringify(capacity?['POOL_PRIORITY_CAPACITY','ROLLBACK_REQUIRED']:[...new Set(tx.findings.map(f=>f.code))])!==JSON.stringify(ref.warnings))return null;
 const peer=modules==='asm,ltm'?'apm,ltm':'asm,ltm';
 const second=fullLookup({...query,modules:peer,baselineSha256:await hash(modeledBaseline(peer))});
 if(!second?.exact||second.template||second.native!=='ACCEPTED')return null;
 return Object.freeze({source:'NAME_COMPARISON',reference:proposalSha256,decision:'UNKNOWN',
  blocked:true,match:false,rollbackVerified:false,eligible:false,nativeVerified:false,deploymentEnabled:false});
}
