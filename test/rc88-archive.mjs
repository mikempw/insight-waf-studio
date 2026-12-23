// Host-only maintenance operation. No writable guest channel. Export exactly
// one attached system disk per reserved VM, sequentially, without guest freeze.
import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {once} from 'node:events';
import {userInfo} from 'node:os';
import {isDeepStrictEqual} from 'node:util';
import {fstatSync,readlinkSync,readSync,closeSync,readFileSync,mkdirSync,statfsSync} from 'node:fs';
import {original} from '../scripts/rc88-admission.mjs';
import {pairObserver} from './rc88-trial.mjs';
import {sealArchive,verifyArchive} from '../lib/rc88-vm-stream.mjs';
import {sha,writePrivate,verifyDirectory,readBackupKey,syncDir} from '../lib/rc88-saved-config.mjs';

const check=ok=>{if(!ok)throw Error('VM backup unconfirmed')};
export function archiveScript(t,slot){
 check([0,1].includes(slot)&&t.name==='F5BIGIP'+(slot+1)&&Number.isSafeInteger(t.id)&&t.id>=100&&
  t.id<=999999999&&/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(t.mac));
 return `set -euo pipefail
ulimit -c 0
id=${t.id}
verify(){
 qm status "$id" | grep -qx 'status: running'
 qm config "$id" --current | awk -F': ' -v id="$id" '
  $1=="name" && $2=="${t.name}" {name++}
  $1=="net0" {split($2,m,/[=,]/); if(tolower(m[2])=="${t.mac}") mac++}
  $1=="virtio0" && $2 ~ ("^[a-zA-Z0-9_-]+:vm-" id "-disk-[0-9]+,") && $2 !~ /backup=|snapshot=|shared=/ && $2 ~ /,size=[1-9][0-9]*G(,|$)/ {disk++}
  $1=="ide2" && $2!="none,media=cdrom" {bad++}
  $1 !~ /^(boot|cores|cpu|ide2|memory|meta|name|net[0-9]+|numa|onboot|ostype|scsihw|smbios1|sockets|unused[0-9]+|virtio0|vmgenid)$/ {bad++}
  END {exit !(name==1&&mac==1&&disk==1&&!bad)}'
}
verify
awk '!/^[[:space:]]*(#|$)/{exit 1}' /etc/vzdump.conf
prior=$(qm config "$id" --current | sha256sum)
exec 3> >(vma verify - >/dev/null)
validator=$!
vzdump "$id" --mode snapshot --stdout 1 --compress 0 --remove 0 --fleecing 0 --quiet 1 --bwlimit 204800 --lockwait 1 --notification-mode legacy-sendmail | tee /dev/fd/3 | zstd -q -1 -T2 -c
exec 3>&-
wait "$validator"
verify
[ "$prior" = "$(qm config "$id" --current | sha256sum)" ]
`;
}
function approval(anchor){
 const s=fstatSync(4);
 check(s.uid===0&&s.isFIFO()&&readlinkSync('/proc/self/fd/4')==='pipe:['+s.ino+']');
 const bytes=Buffer.alloc(256),n=readSync(4,bytes);
 check(n>0&&n<256&&readSync(4,Buffer.alloc(1))===0);
 closeSync(4);
 const [tag,pin,at]=JSON.parse(bytes.subarray(0,n));
 check(tag==='rc88-stream-attached-pair'&&pin===anchor&&Number.isSafeInteger(at)&&
  Date.now()>=at&&Date.now()-at<30000&&bytes.subarray(0,n).equals(Buffer.from(JSON.stringify([tag,pin,at]))));
}
async function stream(host,socket,script,file,key,binding){
 const child=spawn('/usr/bin/ssh',['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes',
  '-oProxyCommand=false','--','root@'+host,'bash -s'],{timeout:3600000,stdio:['pipe','pipe','pipe']});
 const exited=once(child,'close');
 let stage='transfer';
 child.stderr.on('data',buf=>{
  if(buf.includes('unknown option')||buf.includes('400 '))stage='arguments';
  if(buf.includes('vma:'))stage='validator';
  if(buf.includes('ERROR:'))stage='backup';
 });
 child.stdin.on('error',()=>{});
 child.stdin.end(script);
 try{
  const result=await sealArchive(child.stdout,file,key,binding);
  check((await exited)[0]===0);
  return result;
 }catch{
  console.error('Unconfirmed archive stage',stage);
  child.kill();await exited.catch(()=>{});throw Error('Incomplete');
 }
}
export async function archivePair(host,pins,sockets,anchor,args){
 approval(anchor);
 const key=readBackupKey();
 let db;
 try{
  const parent=userInfo().homedir+'/.local/state/insight-studio';
  verifyDirectory(parent);
  const raw=readFileSync(parent+'/rc57-incidents/expectations.json');
  check(sha(raw)===anchor);
  const {targets,controller}=JSON.parse(raw);
  check(targets.length===2&&targets[0].id!==targets[1].id);
  const scripts=targets.map(archiveScript);
  const before=original();
  check(before.binding.inventory===anchor&&before.summary.controllerHolds===0&&before.summary.quarantined===2);
  db=new DatabaseSync(before.path);
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=0; BEGIN IMMEDIATE');
  const unchanged=()=>check(isDeepStrictEqual(before,original()));
  unchanged();
  const {samples,observe}=pairObserver(host,pins,sockets,anchor,args);
  observe();
  const id=randomUUID(),dir=parent+'/archive-'+id;
  mkdirSync(dir,{mode:0o700});verifyDirectory(dir);
  const base={schema:1,id,inventory:anchor,history:before.binding.journalDigest,state:samples[0].stateDigest};
  const files=[];
  for(const slot of [0,1]){
   const stats=statfsSync(dir);
   check(stats.bavail*stats.bsize>260*1024**3);
   unchanged();
   const binding={...base,slot},path=dir+'/'+slot+'.vma.zst.enc';
   console.error('Streaming reserved VM',slot+1);
   const saved=await stream(controller,sockets[2],scripts[slot],path,key,binding);
   check(isDeepStrictEqual(saved,await verifyArchive(path,key,binding)));
   files.push(saved);
   console.error('Stream verified',slot+1);
  }
  observe();unchanged();
  const bytes=Buffer.from(JSON.stringify({...base,files,samples}));
  writePrivate(dir+'/manifest.json',bytes);syncDir(dir);syncDir(parent);
  return {result:'OBSERVED',purpose:'attached-vm-archives',id,pin:sha(bytes),started:samples[0].started,
   finished:samples[1].finished,status:'HOLD',quarantines:2,archives:2,nativeArchiveCheck:true,
   encryptedReadback:true,guestRestoreTested:false,rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false};
 }finally{key.fill(0);db?.close()}
}
