// One attended comparison of both original VEs. Never dispatch an edit,
// retire a historical incident, or turn a local admin decision into a fence.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fstatSync,readlinkSync,readFileSync,readSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {original} from './rc88-admission.mjs';
import {readCandidate} from './rc88-recheck.mjs';
import {compareArchivedProspective,compareProspective} from '../lib/rc88-prospective.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const denied={deploymentEnabled:false,reentryAuthorized:false,rollbackVerified:false,historicalRecoveryVerified:false};
export function approval(raw,owner,uid,inventory,prior,journal,now){
 assert.ok(owner.isFIFO()&&owner.uid===0&&owner.nlink===1&&uid>0);
 const [kind,user,at,anchor,baseline,current]=raw.trimEnd().split(' ');
 assert.ok(kind==='RC88_PAIR_COMPARE'&&user===String(uid)&&Number.isSafeInteger(Number(at)));
 assert.ok(Number(at)>0&&Number(at)<=now&&now-Number(at)<30000);
 for(const pin of [anchor,baseline,current])assert.match(pin,/^[a-f0-9]{64}$/);
 assert.deepEqual([anchor,baseline,current],[inventory,prior,journal]);
 assert.equal(raw,[kind,user,at,anchor,baseline,current].join(' ')+'\n');
 return Number(at);
}
function execute(script,args,timeout){
 const path=fileURLToPath(new URL(script,import.meta.url));
 const r=spawnSync(process.execPath,[path,...args],{encoding:'utf8',env:{PATH:'/usr/bin:/bin'},
  timeout,maxBuffer:16384,stdio:['ignore','pipe','pipe']});
 assert.ok(!r.error&&r.status===0);
 return JSON.parse(r.stdout);
}
export function verifyDrill(drill,summary){
 assert.equal(summary.quarantined,2);
 assert.equal(summary.controllerHolds,0);
 assert.equal(summary.dispositions,0);
 assert.deepEqual(drill,{mode:'drill',journalRestoreChecked:true,...summary,reviewRequired:true,
  reentryAuthorized:false,deploymentEnabled:false,backupRetained:false});
}
export function reviewResult({before,after,drill,prior,pin,first,last,approved,now}){
 assert.deepEqual(before,after);
 verifyDrill(drill,before.summary);
 assert.ok(approved>prior.finished&&approved<=first.started&&now-approved<600000);
 const observed=compareProspective(first,last,now);
 const archived=compareArchivedProspective(prior,last,pin,now);
 assert.equal(observed.stateMatched,true);
 assert.equal(archived.stateMatched,true);
 return {schema:1,purpose:'sandbox-admin-comparison',approved,finished:last.finished,
  profiles:archived.profiles,observations:4,comparisonMatched:true,journalRestoreChecked:true,
  evidence:hash(JSON.stringify([before.binding,approved,observed.evidence,archived.evidence])),
  quarantines:2,status:'HOLD',exclusiveWriterProven:false,serviceRecoveryVerified:false,...denied};
}
function run([anchor,pins,one,two,host,output,archive,pin,...extra]){
 assert.ok(process.platform==='linux'&&process.getuid()>0&&!extra.length);
 const owner=fstatSync(0);
 assert.equal(readlinkSync('/proc/self/fd/0'),'pipe:['+owner.ino+']');
 assert.ok(owner.isFIFO()&&owner.uid===0&&owner.nlink===1);
 const data=Buffer.alloc(512);
 const size=readSync(0,data);
 assert.ok(size>0&&size<512&&readSync(0,Buffer.alloc(1))===0);
 const before=original();
 assert.equal(before.binding.inventory,anchor);
 const prior=readCandidate(archive,pin);
 const journal=hash(readFileSync(before.path));
 const approved=approval(data.subarray(0,size).toString(),owner,process.getuid(),anchor,pin,journal,Date.now());
 const drill=execute('./rc88-local-recovery.mjs',['drill',before.path],30000);
 verifyDrill(drill,before.summary);
 assert.deepEqual(original(),before);
 assert.ok(Date.now()-approved<30000);
 const reply=execute('./rc88-recheck.mjs',[anchor,pins,one,two,host,output,'--compare-baseline',archive,pin],540000);
 const first=readCandidate(join(output,'candidate.json'),reply.candidateDigest);
 const last=JSON.parse(readFileSync(join(output,'repeat.json'),'utf8'));
 const after=original();
 assert.equal(hash(readFileSync(after.path)),journal);
 const result=reviewResult({before,after,drill,prior,pin,first,last,approved,now:Date.now()});
 writeFileSync(join(output,'admin-review.json'),JSON.stringify(result),{mode:0o600,flag:'wx',flush:true});
 console.log(JSON.stringify(result));
}
if(import.meta.main)try{run(process.argv.slice(2))}catch{
 console.error('Comparison incomplete. Check administrator approval, controller, private receipts and device sessions. Both holds remain.');
 process.exitCode=2;
}
