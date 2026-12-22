import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {singletons} from './rc46-platform.mjs';
import {fixtures} from './rc46-lab.mjs';

const actions=new Map([
 ['ntp',[398,'servers { time.example.invalid }']],
 ['analytics',[422,'offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514']],
 ['schedule',[423,'status false']],
 ['schedule-provisioned',[441,'status false']],
]);
export async function render(action){

 const probe=readFileSync(new URL('../offline/src/probe.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(typeof action,'string');
 const provisioning=/^(enable|disable)-(sslo|urldb)$/.exec(action);
 assert.ok(provisioning||actions.has(action));
 const rows=await fixtures();
 const [i,want]=actions.get(action)??[provisioning?.[2]==='sslo'?420:441];
 const {text,id,modules}=rows[i];
 let [query,before,change,undo]=singletons.get(text.trim());
 let group=modules, after=want;
 if(provisioning){
  const [,direction,module]=provisioning;
  const enable=direction==='enable';
  group=enable?'asm,ltm':'asm,ltm,'+module;
  query='sys provision '+module+' level';
  before=enable?'level none':'level nominal';
  after=enable?'level nominal':'level none';
  change='modify sys provision '+module+' '+after;
 }
 const script=probe+`
unset LC_ALL
set -e
ready=$(tmsh -q show sys ready) || exit 69
for field in config license provision; do
 grep -Eq "^[[:space:]]*$field[[:space:]]+yes[[:space:]]*$" <<< "$ready" || exit 69
done
first=$(snapshot)
[[ "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 70
tmsh -q show sys failover | grep -q 'Failover active' || exit 71
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,)
[ "$levels" = '${group}' ] || exit 72
inventory=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive') || exit 73
[ -z "$inventory" ] || exit 73
${action==='analytics'?`listing=$(tmsh -q -c 'cd /; list recursive') || exit 81
grep -Fxq 'analytics global-settings { }' <<< "$listing" || exit 81
unset listing`:''}
read_value(){ tmsh -q -c 'list ${query}' </dev/null | sed '1d;$d' | xargs; }
[ "$(read_value)" = '${before}' ] || exit 74
[ "$(snapshot)" = "$first" ] || exit 75
`+(provisioning?`
tmsh -q -c '${change}' </dev/null >/dev/null || exit 76
echo REQUESTED
`:`
restore(){
 local current
 current=$(read_value) || return 1
 if [ "$current" = '${after}' ]; then
  tmsh -q -c '${undo}' </dev/null >/dev/null || return 1
 fi
 [ "$(read_value)" = '${before}' ] || return 1
 [ "$(snapshot)" = "$first" ] || return 1
}
trap 'restore || exit 80' EXIT
tmsh -q -c '${change}' </dev/null >/dev/null || exit 76
[ "$(read_value)" = '${after}' ] || exit 77
[ "$(snapshot)" != "$first" ] || exit 78
restore || exit 79
trap - EXIT
echo RESTORED
`);
 return {script,id,provisioning:!!provisioning};
}
export async function exercise(args,action){
 const {script,id,provisioning}=await render(action);
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input:script,encoding:'utf8',timeout:180000,maxBuffer:4096,stdio:['pipe','pipe','ignore']});
 assert.equal(r.status,0);
 assert.equal(r.stdout.trim(),provisioning?'REQUESTED':'RESTORED');
 return {result:'OBSERVED',rows:provisioning?[[action,'requested']]:[[id,'restored']]};
}
