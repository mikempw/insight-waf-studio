// Read-only Proxmox observation. No disk, snapshot, module or VM changes.
import {readFileSync,lstatSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {spawnSync} from 'node:child_process';
import {sha} from '../lib/rc88-saved-config.mjs';
const check=x=>{if(!x)throw Error('Temporary disk provenance unconfirmed')};
export function copyScript(id,returned=false){
 check(Number.isSafeInteger(id)&&id>0);
 return 'id='+id+'\n'+`set -euo pipefail
export LC_ALL=C
test -z "$(qm pending "$id"|grep -E '^[+-]'||true)"
test "$(qm listsnapshot "$id" |wc -l)" -eq 4
parent=studio91return114
tmpdisk="vm-$id-disk-9292"
cfg=$(qm config "$id" --current)
echo "$cfg"|grep -Fxq "parent: $parent"
snap=$(qm config "$id" --snapshot "$parent")
disk=$(echo "$snap"|sed -n 's/^virtio0: //p')
src=$(echo "$disk"|cut -d, -f1)
pool=$(echo "$src"|cut -d: -f1)
path=$(pvesm path "$src")
[[ "$path" == /dev/zvol/* ]]
vol=\${path#/dev/zvol/}
[[ "$vol" == */vm-"$id"-disk-* ]]
ref="$vol@studio92trial124"
tmpvol="\${vol%/*}/$tmpdisk"
tmpid="$pool:$tmpdisk"
test "$(pvesm path "$tmpid")" = "/dev/zvol/$tmpvol"
test "$disk" = "$src,iothread=1,size=114G"
test "$(blockdev --getsize64 "$path")" = 122406567936
test "$(zfs get -Hpo value volsize "$vol@$parent")" = 122406567936
`+(returned?`echo "$cfg"|grep -Fxq "virtio0: $disk"
test -z "$(echo "$cfg"|grep -E '^unused1:|disk-9292' || true)"
test ! -e "/dev/zvol/$tmpvol"
test "$(zfs list -r -H -t snapshot "$vol"|wc -l)" -eq 3
echo RETURNED
`:`test "$(zfs get -Hpo value origin "$tmpvol")" = "$ref"
test "$(blockdev --getsize64 "/dev/zvol/$tmpvol")" = 133143986176
echo "$cfg"|grep -Fxq "virtio0: $tmpid,iothread=1,size=124G"
echo "$cfg"|grep -Fxq "unused1: $src"
test "$(zfs get -Hpo value written@studio92trial124 "$vol")" = 0
echo UNWRITTEN
`);
}
export function guardCopy(root,socket,anchor,returned=false){
 const manifest=readFileSync(root+'/rc57-incidents/expectations.json');
 check(sha(manifest)===anchor);
 const {targets,controller}=JSON.parse(manifest);
 check(targets.length===2&&targets[1].name==='F5BIGIP2'&&isIPv4(controller));
 const st=lstatSync(socket);
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const run=spawnSync('/usr/bin/ssh',['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes',
  '-oProxyCommand=false','--','root@'+controller,'bash -s'],{input:copyScript(targets[1].id,returned),
  stdio:['pipe','pipe','ignore'],encoding:'utf8',timeout:20000,maxBuffer:4096});
 check(!run.error&&run.status===0&&run.stdout===(returned?'RETURNED\n':'UNWRITTEN\n'));
}
