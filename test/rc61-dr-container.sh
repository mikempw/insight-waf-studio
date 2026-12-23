#!/bin/sh
# Linux/WSL. Only fixed synthetic rows and explicitly named source files enter the drill.
set -eu
umask 077
cd "$(dirname "$0")/.."
image=$(docker image inspect --format '{{.Id}}' -- "${1:-insight-waf-studio:rc60-local}")
work=$(mktemp -d /dev/shm/studio-dr.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/lib" "$work/scripts"
cp lib/execution-journal.mjs lib/recovery-proof.mjs lib/rc47-readiness.mjs \
  lib/journal-extensions.mjs lib/journal-integrity.mjs "$work/lib/"
cp scripts/journal-recovery.mjs "$work/scripts/"
cd "$work"
cat >drill.mjs <<'JS'
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync,existsSync,writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {openJournal} from './lib/execution-journal.mjs';
import {controllerSchema} from './lib/journal-extensions.mjs';
import {inspectJournal} from './lib/journal-integrity.mjs';
assert.equal(process.getuid(),1000);
assert.match(process.version,/^v24\./);
process.umask(0o077);
const plan={requestId:'first',target:'fixture',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
   .map((key,i)=>[key,String(i+1).repeat(64)]))};
const hash=path=>createHash('sha256').update(readFileSync(path)).digest('hex');
const dbPath='/data/synthetic.sqlite',snapshot='/data/cold.sqlite',out='/data/restored.sqlite';
function run(...args){
 const result=spawnSync(process.execPath,['scripts/journal-recovery.mjs',...args],{encoding:'utf8',timeout:15000});
 if(result.error)throw result.error;
 return result;
}
if(process.argv[2]==='source'){
 const journal=openJournal(dbPath,{clock:()=>100});
 const scope=journal.approve(plan,'reviewer',200);
 journal.begin(plan);
 journal.record(scope,'APPLYING');
 journal.close();
 const db=new DatabaseSync(dbPath);
 db.exec(controllerSchema);
 db.exec("INSERT INTO lab_controller VALUES(1,'fixture-owner','journal50',100)");
 db.close();
 const before=hash(dbPath);
 const result=run('backup',dbPath,snapshot);
 assert.equal(result.status,0,result.stderr);
 assert.equal(hash(dbPath),before);
 const receipt=JSON.parse(result.stdout);
 assert.equal(receipt.sha256,hash(snapshot));
 console.log(JSON.stringify({scope,receipt}));
 console.log(readFileSync(snapshot,'base64'));
}else{
 assert.equal(existsSync(dbPath),false);
 const {scope,receipt}=JSON.parse(readFileSync('receipt','utf8'));
 assert.equal(hash(snapshot),receipt.sha256);
 const altered='/data/modified.sqlite';
 writeFileSync(altered,readFileSync(snapshot));
 const db=new DatabaseSync(altered);
 db.exec('DELETE FROM lab_controller');
 db.close();
 assert.notEqual(hash(altered),receipt.sha256);
 const rejected=run('restore',altered,out,receipt.sha256);
 assert.equal(rejected.status,1);
 assert.match(rejected.stderr,/Journal operation failed/);
 assert.equal(existsSync(out),false);
 const valid=run('restore',snapshot,out,receipt.sha256);
 assert.equal(valid.status,0,valid.stderr);
 assert.deepEqual(JSON.parse(valid.stdout),{...receipt,mode:'restore'});
 assert.equal(hash(out),receipt.sha256);
 const view=new DatabaseSync(out,{readOnly:true});
 view.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
 const report=inspectJournal(view);
 assert.equal(report.controllerHolds,1);
 assert.equal(report.events,3);
 assert.equal(view.prepare('SELECT owner FROM lab_controller').get().owner,'fixture-owner');
 view.close();
 const j=openJournal(out,{clock:()=>110});
 try{
  assert.deepEqual(j.pending(),[{target:plan.target,scope,state:'APPLYING'}]);
  const next={...plan,requestId:'retry',target:'FIXTURE'};
  j.approve(next,'reviewer',200);
  assert.throws(()=>j.begin(next),/UNIQUE constraint failed: rehearsals.target/);
  assert.deepEqual(j.pending(),[{target:plan.target,scope,state:'APPLYING'}]);
 }finally{j.close()}
 assert.equal(hash(snapshot),receipt.sha256);
 console.log('PASS',process.version,'restored pending scope and controller hold, rejected altered snapshot and competing target');
}
JS
run_container(){
 docker run --rm -i --pull=never --network none --no-healthcheck --user 1000:1000 \
   --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 \
   --tmpfs /data:uid=1000,gid=1000,mode=0700,nosuid,nodev,noexec,size=16m \
   --workdir /data "$image" sh -ec 'umask 077; tar xf -; exec node drill.mjs "$1"' sh "$1"
}
tar cf source.tar lib scripts drill.mjs
run_container source <source.tar >transfer
# The source container and its tmpfs are gone before the restore starts.
test "$(wc -l <transfer)" -eq 2
head -n 1 transfer >receipt
tail -n 1 transfer | base64 -d >cold.sqlite
tar cf restore.tar lib scripts drill.mjs receipt cold.sqlite
run_container restore <restore.tar
