// The original Studio journal owner prepares review-only recovery plans.
// The active journal, enrollment policy and SSH sessions are never modified.
import {userInfo} from 'node:os';
import {linkSync,unlinkSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {withControllerLock} from '../lib/rc88-controller-lock.mjs';
import {original} from './rc88-admission.mjs';
import {composePair,planFile,planSummary} from '../lib/rc91-recovery-plans.mjs';
import {sha,protectedFile,verifyDirectory,writePrivate,syncDir} from '../lib/rc88-saved-config.mjs';
import {validateArchiveManifest} from './rc88-vm-backup.mjs';
import {assertArchiveSamples} from '../lib/rc88-prospective.mjs';

const check=ok=>{if(!ok)throw Error('Unconfirmed recovery source')};
const root=userInfo().homedir+'/.local/state/insight-studio';
const read=path=>JSON.parse(protectedFile(path,65536));
const hash=value=>sha(JSON.stringify(value));

export function recordedBaseline(first,second,comparison){
 // Historical reference only. Do not reissue a stale receipt as fresh.
 for(const r of [first,second]){
  assertArchiveSamples(r.samples,r.stateDigest);
  check(r.evidence===hash(['rc88/prospective-baseline',r.samples])&&r.started===r.samples[0].started&&
   r.finished===r.samples[1].finished&&r.status==='HOLD'&&r.deploymentEnabled===false);
 }
 check(first.finished<second.started&&first.stateDigest===second.stateDigest&&
  new Set([...first.samples,...second.samples].map(x=>x.challenge)).size===4&&
  comparison.evidence===hash(['rc88/prospective-comparison',false,first.evidence,second.evidence])&&
  comparison.stateMatched===true&&comparison.scopedBaselineMatched===true&&comparison.archived===false&&
  comparison.started===first.started&&comparison.finished===second.finished&&
  comparison.status==='HOLD'&&comparison.deploymentEnabled===false&&comparison.rollbackVerified===false);
 return {at:second.finished,evidence:comparison.evidence,state:second.stateDigest};
}

function prepare(before,targets,dir,report){
 verifyDirectory(dir);
 const baseline=recordedBaseline(...['candidate','repeat','comparison'].map(n=>read(dir+'/'+n+'.json')));
 const capture=read(report);
 const {id,pin}=capture;
 check(capture.purpose==='attached-vm-archives'&&capture.status==='HOLD'&&capture.archives===2&&
  capture.nativeArchiveCheck===true&&capture.encryptedReadback===true&&
  typeof id==='string'&&/^[a-f0-9-]{36}$/.test(id));
 const path=root+'/archive-'+id;
 verifyDirectory(path);
 const {base,files}=validateArchiveManifest(protectedFile(path+'/manifest.json',65536),id,pin,capture);
 check(base.inventory===before.binding.inventory&&base.history===before.binding.journalDigest&&
  baseline.at>before.summary.watermark&&baseline.at>capture.finished);
 const record=composePair(before.binding,targets,baseline,{id,pin,streams:files.map(f=>f.encrypted)},Date.now());
 const temp=root+'/.recovery-'+randomUUID();
 writePrivate(temp,Buffer.from(JSON.stringify(record)));
 try{
  check(same(before,original()));
  linkSync(temp,root+'/'+planFile);
 }finally{unlinkSync(temp)}
 syncDir(root);
}

async function run(){
 const [action,...args]=process.argv.slice(2);
 check(process.platform==='linux'&&process.getuid()>0&&
  ((action==='prepare'&&args.length===2)||(action==='check'&&!args.length)));
 process.umask(0o077);
 verifyDirectory(root);
 const before=original();
 return withControllerLock(before.path,()=>{
  check(same(before,original())&&before.summary.quarantined===2&&before.summary.controllerHolds===0);
  const inventory=protectedFile(root+'/rc57-incidents/expectations.json',65536);
  check(sha(inventory)===before.binding.inventory);
  const {targets}=JSON.parse(inventory);
  if(action==='prepare')prepare(before,targets,...args);
  const summary=planSummary(root,before.binding,targets);
  check(same(before,original()));
  return {status:'HOLD',...summary,quarantined:2,independentApproval:false,
   exclusiveWriterProven:false,rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false};
 });
}
if(import.meta.main)try{
 console.log(JSON.stringify(await run()));
 process.exitCode=1;
}catch{
 console.error('HOLD. Could not confirm both drafts. Check the original Studio records and file permissions. Existing plans are never replaced.');
 process.exitCode=2;
}
