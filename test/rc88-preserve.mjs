// Attended, read-only capture of existing saved files on the original pair.
// No tmsh save, UCS creation, configuration writes or stdout export via MCP.
import {spawnSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {mkdirSync,readFileSync,rmSync} from 'node:fs';
import {userInfo} from 'node:os';
import {isDeepStrictEqual} from 'node:util';
import {original} from '../scripts/rc88-admission.mjs';
import {sandboxProgress} from '../lib/rc88-sandbox-progress.mjs';
import {prospectiveReceipt,compareProspective} from '../lib/rc88-prospective.mjs';
import {pairObserver} from './rc88-trial.mjs';
import {filenames,readBackupKey,sha,validateSaved,sealSaved,verifyDirectory,
 verifyBundle,writePrivate,syncDir} from '../lib/rc88-saved-config.mjs';

const check=ok=>{if(!ok)throw Error('Saved file capture incomplete')};
export function captureScript(binding,mac,name){
 check(filenames.includes(name)&&/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)&&
  ['asm,ltm','apm,ltm'].includes(binding.modules)&&
  /^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(binding.snapshot));
 const probe=readFileSync(new URL('../offline/src/probe.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 return probe+`
unset LC_ALL
set -eo pipefail
exec 2>/dev/null
file=/config/${name}
bound(){
 [ "$(cat /sys/class/net/eth0/address)" = '${mac}' ]
 [ "$(tmsh -q list sys provision level </dev/null | awk '$1=="sys"{m=$3} $1=="level" && $2!="none"{print m, $2}' | sort | paste -sd, -)" = '${binding.modules.split(',').map(m=>m+' nominal').join(',')}' ]
 current=$(snapshot </dev/null)
 [ "$current" = '${binding.snapshot}' ]
 [ -f "$file" ] && [ ! -L "$file" ] && [ "$(readlink -f "$file")" = "$file" ] || exit 76
}
bound
before=$(stat -c '%d:%i:%s:%y:%z' "$file")
size=$(stat -c %s "$file")
[ "$size" -gt 0 ] && [ "$size" -le 33554432 ] || exit 77
sum=$(digest < "$file")
printf '%s %s\\n' "$size" "$sum"
cat "$file"
bound
[ "$sum" = "$(digest < "$file")" ]
[ "$before" = "$(stat -c '%d:%i:%s:%y:%z' "$file")" ]
`;
}
function capture(transport,input,key,binding){
 const r=spawnSync('/usr/bin/ssh',[...transport,'bash -s'],{input,timeout:45000,
  stdio:['pipe','pipe','ignore'],maxBuffer:33554432+128});
 try{
  check(!r.error&&r.status===0);
  const data=validateSaved(r.stdout),blob=sealSaved(data,key,binding);
  return {blob,entry:{size:data.length,sha256:sha(data),encrypted:sha(blob)}};
 }finally{r.stdout?.fill(0)}
}

export async function preserve(host,pins,sockets,anchor,args){
 const key=readBackupKey();
 try{
  const before=original();
  check(before.binding.inventory===anchor&&sandboxProgress().next==='baseline');
  const parent=userInfo().homedir+'/.local/state/insight-studio';
  verifyDirectory(parent);
  const raw=readFileSync(parent+'/rc57-incidents/expectations.json');
  check(sha(raw)===anchor);
  const {targets}=JSON.parse(raw);
  const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args);
  observe();observe();
  const first=prospectiveReceipt(samples.slice());
  const id=randomUUID(),dir=parent+'/saved-'+id;
  const base={schema:1,id,inventory:anchor,incident:before.binding.journalDigest,state:first.stateDigest};
  const files=[];
  mkdirSync(dir,{mode:0o700});
  try{
   verifyDirectory(dir);
   for(const slot of [0,1]){
    const [transport,binding]=bind(slot);
    check(targets[slot].host===binding.host);
    for(const name of filenames){
     const script=captureScript(binding,targets[slot].mac,name);
     const {blob,entry}=capture(transport,script,key,{...base,slot,name});
     writePrivate(dir+'/'+slot+'-'+name+'.enc',blob);
     files.push(entry);
    }
   }
   observe();observe();
   const second=prospectiveReceipt(samples.slice(2));
   const summary=compareProspective(first,second);
   check(isDeepStrictEqual(before,original()));
   const progress=sandboxProgress(first,second);
   check(progress.next==='backups'&&summary.stateMatched);
   const bytes=Buffer.from(JSON.stringify({...base,files,first,second}));
   writePrivate(dir+'/manifest.json',bytes);
   syncDir(dir);syncDir(parent);
   const pin=sha(bytes),verified=verifyBundle(dir,key,pin,id);
   return {result:'OBSERVED',purpose:'saved-pair',id,pin,finished:second.finished,
    comparison:summary,progress,...verified,status:'HOLD',quarantines:2};
  }catch(e){
   rmSync(dir,{recursive:true,force:true});
   throw e;
  }
 }finally{key.fill(0)}
}
