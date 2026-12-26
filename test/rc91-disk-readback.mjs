import {spawnSync} from 'node:child_process';
import {lstatSync} from 'node:fs';
import {pairedTransport} from './rc88-singletons.mjs';
import {exactFields} from '../lib/incident-review.mjs';
const check=ok=>{if(!ok)throw Error('Disk measurement unconfirmed')};

// Read only. The device never returns a directory path, volume name,
// inventory identifier, or saved configuration line to the controller.
export function diskListingScript(){
 return `set -eo pipefail
tmsh -q list sys disk logical-disk all-properties </dev/null | awk '
 $1=="size"||$1=="vg-free"||$1=="vg-in-use"||$1=="vg-reserved"{
  if(++seen[$1]!=1||$2!~/^[0-9]+$/)exit 1
  value[$1]=$2
 }
 END{
  if(length(seen)!=4)exit 1
  print value["size"],value["vg-free"],value["vg-in-use"],value["vg-reserved"]
 }'
tmsh -q show sys disk directory </dev/null | awk '
 $1=="/config"&&$2~/^[0-9]+$/ {count++; print $2}
 END{if(count!=1)exit 1}'
blockdev --getsize64 /dev/vda </dev/null
`;
}
export function checkDiskFields(d){
 check(exactFields(d,['sizeMiB','freeMiB','usedMiB','reservedMiB','configKiB','bytes'])&&
  Object.values(d).every(n=>Number.isSafeInteger(n)&&n>=0)&&
  d.sizeMiB>0&&d.sizeMiB*1048576===d.bytes&&d.configKiB>0&&
  d.configKiB<=d.usedMiB*1024&&d.usedMiB+d.freeMiB<=d.sizeMiB&&d.reservedMiB<=d.sizeMiB);
 return d;
}
export function parseDisk(output){
 check(typeof output==='string'&&/^\d+ \d+ \d+ \d+\n\d+\n\d+\n$/.test(output));
 const [sizeMiB,freeMiB,usedMiB,reservedMiB,configKiB,bytes]=output.trim().split(/\s/).map(Number);
 return checkDiskFields({sizeMiB,freeMiB,usedMiB,reservedMiB,configKiB,bytes});
}
export function diskListing(args,binding){
 const fixed=pairedTransport(args,binding);
 const st=lstatSync(fixed[1]);
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const result=spawnSync('/usr/bin/ssh',[...fixed,'bash -s'],{
  input:diskListingScript(),encoding:'utf8',timeout:90000,maxBuffer:4096,stdio:['pipe','pipe','ignore']
 });
 check(result.status===0&&!result.error);
 return parseDisk(result.stdout);
}
