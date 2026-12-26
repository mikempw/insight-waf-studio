// Only reachable through an enrolled Studio inspection with an attended
// pair reservation. Authenticate the original copy before observing either VE.
import {userInfo} from 'node:os';
import {isDeepStrictEqual} from 'node:util';
import {readFileSync} from 'node:fs';
import {original} from '../scripts/rc88-admission.mjs';
import {readBackupKey,protectedFile,verifyBundle,verifyDirectory,sha} from '../lib/rc88-saved-config.mjs';
import {assertArchiveSamples} from '../lib/rc88-prospective.mjs';
import {pairObserver} from './rc88-trial.mjs';
import {verifySaved91,readback} from './rc88-readback.mjs';

const check=ok=>{if(!ok)throw Error('Recovery inspection incomplete')};
export function openRecovery(parent,receipt,key,binding){
 verifyDirectory(parent);
 const {id,pin,result,purpose,byteRestoreChecked,savedFiles}=JSON.parse(protectedFile(receipt,65536));
 check(result==='OBSERVED'&&purpose==='saved-pair'&&byteRestoreChecked===true&&savedFiles===4&&
  typeof id==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id));
 const dir=parent+'/saved-'+id;
 verifyBundle(dir,key,pin,id);
 const bytes=protectedFile(dir+'/manifest.json',65536);
 check(sha(bytes)===pin);
 const m=JSON.parse(bytes);
 check(m.inventory===binding.inventory&&m.incident===binding.journalDigest);
 return m;
}
export function recoverPair(host,pins,sockets,anchor,args,receipt){
 const before=original(),parent=userInfo().homedir+'/.local/state/insight-studio';
 const key=readBackupKey();
 let m;
 try{m=openRecovery(parent,receipt,key,before.binding)}finally{key.fill(0)}
 const raw=readFileSync(parent+'/rc57-incidents/expectations.json');
 check(sha(raw)===anchor&&m.inventory===anchor);
 const {targets}=JSON.parse(raw);
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args,true);
 const profiles=[];
 console.error('Recovery baseline');
 observe();
 try{
  for(const slot of [0,1]){
   const [transport,binding]=bind(slot);
   check(binding.host===targets[slot].host);
   const expected=m.files.slice(slot*2,slot*2+2).map(f=>f.sha256);
   console.error('Recovery file check',slot);
   const saved=verifySaved91(transport,binding,targets[slot].mac,expected);
   console.error('Recovery module check',slot);
   profiles.push({...readback(transport,binding),saved});
  }
 }finally{
  console.error('Recovery postcheck');
  observe();
 }
 console.error('Recovery consistency');
 const [a,b]=samples;
 assertArchiveSamples(samples,a.stateDigest);
 check(Date.now()-b.finished<=10000&&isDeepStrictEqual(before,original()));
 return {result:'OBSERVED',purpose:'saved-recovery',status:'HOLD',validationOnly:true,unchanged:true,
  started:a.started,finished:b.finished,version:a.version,build:a.build,profiles,byteRestoreChecked:true,
  archiveStateMatched:m.state===a.stateDigest,scopedBaselineMatched:true,historicalBaselineMatched:a.historicalBaselineMatched,
  quarantines:2,exclusiveWriterProven:false,rollbackVerified:false,serviceRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
}
