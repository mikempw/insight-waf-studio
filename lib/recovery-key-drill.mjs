// Compare restored lab signers with an isolated, authenticated snapshot.
// This protocol has no device, approval, incident decision or dispatch API.
import {createHash,randomBytes,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {createReadStream,constants,lstatSync} from 'node:fs';
import {loadSigners} from './recovery-custody.mjs';
import {pins} from './recovery-proof.mjs';
import {inspectJournal} from './journal-integrity.mjs';

function check(ok){if(!ok)throw Error('Recovery key drill incomplete')}

async function checkFile(path,expected){
 const st=lstatSync(path,{bigint:true});
 check(st.isFile()&&st.uid===BigInt(process.getuid())&&st.nlink===1n&&(st.mode&0o7777n)===0o600n);
 const hash=createHash('sha256');
 for await(const chunk of createReadStream(path,{flags:constants.O_RDONLY|constants.O_NOFOLLOW}))hash.update(chunk);
 check(hash.digest('hex')===expected);
 return [st.dev,st.ino,st.ctimeNs,st.mtimeNs].join('/');
}

export async function checkRestoredSigners(path,expected,observerPath,reviewerPath,openSecrets){
 const generation=await checkFile(path,expected);
 const db=new DatabaseSync(path,{readOnly:true});
 let secrets;
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
  const {recovery}=inspectJournal(db,{includeRecovery:true});
  check(recovery.openChanges>0&&recovery.missingPlans===0&&
   recovery.missingAuthorityPairs===0&&recovery.missingChallenges===0);
  // Do not transfer credit from one pending scope to another signer pair.
  const pairs=db.prepare(`SELECT DISTINCT observer,reviewerKey
   FROM rehearsals JOIN recovery_authorities USING(scope)
   WHERE state NOT IN ('CANCELLED','VERIFIED','RECOVERED_FAILURE') LIMIT 2`).all();
  check(pairs.length===1);
  secrets=openSecrets();
  const keys=loadSigners(observerPath,secrets[0],reviewerPath,secrets[1]);
  const [observer,reviewer]=pins({observer:keys.observer.publicKey,reviewer:keys.reviewer.publicKey});
  check(pairs[0].observer===observer&&pairs[0].reviewerKey===reviewer);
  for(const role of ['observer','reviewer']){
   // A fresh, fixed-purpose possession check. No caller-provided message
   // or reusable signature is accepted, emitted or stored.
   const challenge=JSON.stringify(['studio/rc88/offline-key-drill',role,expected,randomBytes(32).toString('hex')]);
   const signature=Buffer.from(keys[role].sign(challenge),'hex');
   check(verify(null,Buffer.from(challenge),keys[role].publicKey,signature));
  }
  check(generation===await checkFile(path,expected));
  return {...recovery,signerAccessTested:true};
 }finally{
  if(secrets)for(const secret of secrets)secret.fill(0);
  db.close();
 }
}
