// Controller-owned prospective recovery instructions. These records can be
// displayed and checked but cannot be submitted to either execution journal.
import {isDeepStrictEqual as same} from 'node:util';
import {createHash} from 'node:crypto';
import {protectedFile,verifyDirectory} from './rc88-saved-config.mjs';

const sha=data=>createHash('sha256').update(data).digest('hex');
const digest=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const check=ok=>{if(!ok)throw Error('Recovery pair unconfirmed')};
const profiles=['asm,ltm','apm,ltm'];
const held={status:'DRAFT',historicalRecoveryVerified:false,rollbackVerified:false,
 independentApproval:false,exclusiveWriterProven:false,reentryAuthorized:false,deploymentEnabled:false};
export const planFile='rc91-recovery-plans.json';

function makePlan(target,slot,record){
 const {binding,archive,baseline}=record;
 const id=sha(target.host);
 const entries=binding.pair.filter(([key])=>key===id);
 check(entries.length===1&&entries[0].length===2&&digest(entries[0][1])&&target.modules===profiles[slot]);
 const material=archive.streams[slot];
 check(digest(material));
 const reference={target:id,modules:profiles[slot],historicalScope:entries[0][1],
  disk:{archive:archive.id,slot,encrypted:material,manifest:archive.pin},
  recordedState:baseline.state,version:'17.5.1.6',build:'0.0.25'};
 const instructions={
  operation:'ltm.pool.modify',pool:'/Common/qa_origin',member:'/Common/qa_backend_b:8443',
  before:5,after:15,restore:5,probes:16,expectedOrigins:['A','B','A'],
  preconditions:['AUTHENTICATED_RECOVERY_DECISION','LICENSED_RESTORE_PROOF','EXCLUSIVE_MANAGEMENT',
   'FRESH_PAIRED_BASELINE','ISOLATED_NETWORK','SETUP_AND_INVERSE_REHEARSED','SINGLE_USE_APPROVAL'],
  onInterruption:'Hold the target. Require a settled read under the original fence. Never retry a dispatched change.',
  onChanged:'Require the exact approved post-image and a current fence before one conditional inverse. Stop on drift.',
  onRestored:'Check both full and scoped digests, all baseline probes and the final read before removing fixtures.',
  cleanup:'Reverse completed setup steps only, under the original fence. Recheck the pre-fixture state.',
  onUnknown:'Keep the reservation. Require separate recovery review before any disk restore or further write.'
 };
 const plan={...reference,...instructions,...held};
 return {...plan,planId:sha(JSON.stringify([binding,baseline,plan]))};
}

export function composePair(binding,targets,baseline,archive,preparedAt){
 check(digest(binding.inventory)&&digest(binding.journalDigest)&&binding.pair.length===2&&
  targets.length===2&&new Set(binding.pair.map(p=>p[1])).size===2);
 check(digest(baseline.evidence)&&digest(baseline.state)&&Number.isSafeInteger(baseline.at)&&
  baseline.at>0&&Number.isSafeInteger(preparedAt)&&preparedAt>=baseline.at);
 check(typeof archive.id==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(archive.id)&&
  digest(archive.pin)&&archive.streams.length===2&&new Set(archive.streams).size===2);
 const record={schema:1,purpose:'prospective-recovery-only',preparedAt,binding,
  baseline:{at:baseline.at,evidence:baseline.evidence,state:baseline.state},
  archive:{id:archive.id,pin:archive.pin,streams:archive.streams},...held};
 const plans=targets.map((t,i)=>makePlan(t,i,record));
 check(plans[0].target!==plans[1].target);
 return structuredClone({...record,plans});
}

// Rebuild from the current original pair and the protected archive. Never
// accept a self-declared authorization flag or emit target or archive IDs.
export function planSummary(root,binding,targets,now=Date.now()){
 verifyDirectory(root);
 const bytes=protectedFile(root+'/'+planFile,32768);
 const saved=JSON.parse(bytes);
 const {baseline,archive,preparedAt}=saved;
 const rebuilt=composePair(binding,targets,baseline,archive,preparedAt);
 check(preparedAt<=now&&same(rebuilt,saved)&&bytes.equals(Buffer.from(JSON.stringify(rebuilt))));
 const dir=root+'/archive-'+archive.id;
 verifyDirectory(dir);
 const manifest=protectedFile(dir+'/manifest.json',65536);
 check(sha(manifest)===archive.pin);
 const m=JSON.parse(manifest);
 check(m.id===archive.id&&m.inventory===binding.inventory&&m.history===binding.journalDigest&&
  same(m.files.map(f=>f.encrypted),archive.streams));
 return {drafts:2,preparedAt};
}
