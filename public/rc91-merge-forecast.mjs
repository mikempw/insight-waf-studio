// Derive display context from the strict merge report, independently of
// archived outcomes. Object families describe the proposal only. In particular
// an LTM DNS profile does not establish that BIG-IP DNS was provisioned.
import {modeledBaseline} from './merge-generator.mjs';
import {boundMergeRecovery} from './rollback-evidence.mjs';

const labels={
 afm:'AFM',apm:'APM',asm:'ASM',avr:'AVR',cgnat:'CGNAT',dos:'DoS',fps:'Fraud Protection',
 gtm:'DNS / GTM',ilx:'iRules LX',lc:'Link Controller',ltm:'LTM',pem:'PEM',sslo:'SSLO',
 swg:'SWG',urldb:'URL database',auth:'Administration',cm:'Device groups',net:'Network',
 security:'Security',sys:'System',other:'Other'
};
const provisioned=new Set(['afm','apm','asm','avr','cgnat','dos','fps','gtm','ilx','lc','ltm','pem','sslo','swg','urldb']);
const families=[
 [/^security firewall /,'afm'],[/^security anti-fraud /,'fps'],[/^security dos /,'dos'],
 [/^(analytics |ltm profile analytics )/,'avr'],[/^ltm lsn-pool /,'cgnat'],
 [/^sys provision sslo$/,'sslo'],[/^sys url-db(?: |$)/,'urldb']
];
function family(object){
 const mapped=families.find(([pattern])=>pattern.test(object));
 if(mapped)return mapped[1];
 const name=object.split(' ',1)[0];
 return Object.hasOwn(labels,name)?name:'other';
}
const display=keys=>keys.map(k=>labels[k]).join(' + ');
const hash=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(value))),n=>n.toString(16).padStart(2,'0')).join('');

// The caller displays the separately bound Rust advisory for REVIEW reports.
// Neither a model pass nor the presence of a module in a modeled profile
// establishes license, provisioning, service behavior or recovery on a device.
export async function mergeForecast(tx,base,proposal,profile=null){
 try{
  if(typeof base!=='string'||!base.trim()||typeof proposal!=='string'||!proposal.trim()||
   tx?.mode!=='merge'||tx.strict!==true||tx.target_version!=='17.5.1.6'||tx.error||
   tx.native_verified!==false||tx.network_objects!==0||tx.manual_rollback?.status!=='NOT_REQUESTED'||
   !['PASS','FAIL','REVIEW'].includes(tx.status)||
   !Array.isArray(tx.findings)||tx.finding_count!==tx.findings.length||!Array.isArray(tx.changes))return null;
  const modules=profile===null?[]:profile.split(',');
  if(profile!==null&&(modules.some(m=>!provisioned.has(m))||new Set(modules).size!==modules.length||
    modeledBaseline(profile)!==base))return null;
  const r=tx.change_report,pass=tx.status==='PASS';
  const rollbackOnly=tx.status==='FAIL'&&tx.forward_status==='PASS'&&tx.findings.length===1&&
    tx.findings[0].source==='rollback'&&tx.findings[0].code==='ROLLBACK_REQUIRED'&&
    tx.generated_rollback?.status==='UNAVAILABLE'&&r.rollback?.generated==='UNAVAILABLE';
  if(!rollbackOnly&&tx.forward_status!==tx.status)return null;
  if(r.schema!=='bigip-offline/change-review-v1'||r.mode!=='merge'||r.strict!==true||
    r.target!==tx.target_version||r.status!==tx.status||r.forward_status!==tx.forward_status||
    r.finding_count!==tx.findings.length||r.sha256.network!==null||
    !['READY_FOR_REVIEW','REVIEW','BLOCK'].includes(r.decision)||
    r.coverage_gaps!==tx.coverage.gap_count||tx.rollback_gate?.verified!==pass||
    r.rollback.gate?.verified!==pass||r.baseline_objects!==tx.baseline_objects)return null;
  if(pass){
   if(!await boundMergeRecovery(tx,base,proposal))return null;
  }else{
   if(r.decision!=='BLOCK'||r.sha256.rollback!==null||(!rollbackOnly&&tx.generated_rollback?.status!=='NOT_RUN')||
     !tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED')||tx.findings.some(f=>!['FAIL','REVIEW'].includes(f.level))||
     tx.findings.some(f=>f.level==='FAIL')!==(tx.status==='FAIL')||
     r.sha256.baseline!==await hash(base)||r.sha256.proposal!==await hash(proposal))return null;
  }
  const kinds=[...new Set(tx.changes.map(c=>family(c.object)))].sort();
  const missing=profile===null?[]:kinds.filter(k=>provisioned.has(k)&&!modules.includes(k));
  const summary=pass?(r.decision==='BLOCK'?'The model completed the merge, but risk findings block the change.':
   'The strict model passed. MCPD acceptance on your device remains unverified.'):
   rollbackOnly?'The forward model passed. The generated rollback could not restore a clean baseline. MCPD acceptance remains unverified.':
   tx.status==='FAIL'?'The model predicts a rejection. Resolve the blocking findings before retrying.':
   'The strict model requires review. A forward prediction cannot resolve rollback or service risks.';
  const scope=missing.length?'The selected lab profile does not list '+display(missing)+
    '. Validate on a sandbox with the required modules provisioned before relying on this combination.':
    'Check provisioning and service behavior on the target separately.';
  const filterLimit=tx.status==='REVIEW'&&tx.findings.every(f=>['OPAQUE','ROLLBACK_REQUIRED'].includes(f.code))&&
   kinds.some(k=>['afm','avr','cgnat','fps','pem'].includes(k))&&
   tx.changes.some(c=>c.object.startsWith('apm url-filter '));
  const caution=filterLimit?' The committed URL filter recovery test used APM + ASM + LTM + SWG. The separate APM + LTM check discarded the commands. '+
    'Rollback for this combination remains unverified. Confirm the filter is visible and test restoration on a sandbox with the same modules.':'';
  return Object.freeze({title:'Offline merge'+(kinds.length?' · '+display(kinds):''),
   message:summary+' '+scope+caution,kinds:Object.freeze(kinds),missing:Object.freeze(missing),
   source:'STRICT_MODEL',nativeVerified:false,rollbackVerified:false,eligible:false,deploymentEnabled:false});
 }catch{return null}
}
