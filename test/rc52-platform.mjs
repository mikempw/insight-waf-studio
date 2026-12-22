// Fixed tests only on dedicated snapshot-backed VEs. A settings-only recovery
// with residual inventory is a hold, never a verified inverse.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {singletons} from './rc46-platform.mjs';
import {render} from './rc47-platform.mjs';
const ready=`tmsh -q show sys ready|awk '$1~/^(config|license|provision)$/{if($2!="yes")bad=1;n[$1]++}END{exit bad||n["config"]!=1||n["license"]!=1||n["provision"]!=1}'`;
const file=name=>readFileSync(new URL('../offline/src/'+name+'.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
export async function platformScript(action){
 if(['enable-sslo','disable-sslo'].includes(action))return (await render(action)).script;
 if(action==='v21-probe')return file('probe')+'\n'+file('interactive')+`
unset LC_ALL
set -e
tmsh -q show sys version|awk '$1=="Version"&&$2=="21.1.0"{v++}$1=="Build"&&$2=="0.0.38"{b++}END{exit !(v==1&&b==1)}'
if ! ${ready} || ! tmsh -q show sys mcp-state|awk '/Running Phase/&&$NF=="running"{p++}/Last Configuration Load Status/&&$NF=="full-config-load-succeed"{s++}END{exit !(p==1&&s==1)}'; then
 echo NOT_READY
 exit
fi
first=$(snapshot)
[[ "$first" == '21.1.0 0.0.38 nominal Standalone '* ]]
${ready}
tmsh -q show sys failover|grep -q '^Failover active'
[ -z "$(tmsh -q -c 'cd /;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive')" ]
add='create ltm node /Common/qa_rc52 address 192.0.2.12'
undo='delete ltm node /Common/qa_rc52'
[ "$(interactive_check "$add")" = CLEAN ]
[ "$(snapshot)" = "$first" ]
[ "$(interactive_check "$add" "$undo")" = CLEAN ]
[ "$(snapshot)" = "$first" ]
echo VALIDATED_ONLY
`;
 const guard=file('probe')+'\n'+file('interactive')+`
unset LC_ALL
set -e
first=$(snapshot)
[[ "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]]
${ready}
tmsh -q show sys failover|grep -q '^Failover active'
[ -z "$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive')" ]
`;
 if(action==='boot-v21')return guard+`
tmsh -q show sys software status|awk '$1=="HD1.2"&&$2=="BIG-IP"&&$3=="21.1.0"&&$4=="0.0.38"&&$5=="no"&&$6=="complete"&&$7=="yes"{n++}END{exit n!=1}'
tmsh -q show sys software status|awk '$1=="HD1.3"&&$3=="17.5.1.6"&&$5=="yes"{n++}END{exit n!=1}'
[ "$(snapshot)" = "$first" ]
tmsh -q reboot volume HD1.2 </dev/null >/dev/null
echo REQUESTED
`;
 assert.equal(action,'analytics');
 const [query,before,change,undo]=[...singletons.values()].find(row=>row[0].startsWith('analytics '));
 return guard+`
[ "$(tmsh -q list sys provision level|awk '$1=="sys"{m=$3}$1=="level"&&$2!="none"{print m}'|sort|paste -sd,)" = apm,ltm ]
read_value(){ tmsh -q -c 'list ${query}' </dev/null | sed '1d;$d' | xargs; }
[ "$(read_value)" = '${before}' ]
inventory(){ tmsh -q -c 'cd /;list recursive'; }
[ "$(inventory |awk '/^analytics global-settings /{n++} END{print n+0}')" = 0 ]
[ "$(interactive_check '${change}' '${undo}')" = CLEAN ]
[ "$(snapshot)" = "$first" ]
trap 'if [ "$(read_value)" = "offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514" ]; then tmsh -q -c "\$undoCmd" </dev/null >/dev/null; fi' EXIT
undoCmd='${undo}'
tmsh -q -c '${change}' </dev/null >/dev/null
[ "$(read_value)" = 'offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514' ]
tmsh -q -c '${undo}' </dev/null >/dev/null
[ "$(read_value)" = '${before}' ]
trap - EXIT
if [ "$(snapshot)" = "$first" ]; then echo EXACT; exit; fi
read -r version build level state baseline rest <<< "$first"
[ "$(inventory|sed '/^analytics global-settings { }$/d'|digest)" = "$baseline" ]
echo RESIDUAL
`;
}
export async function platform(args,action){
 const input=await platformScript(action);
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input,encoding:'utf8',timeout:180000});
 if(r.status!==0)console.error('platform unconfirmed',r.status,r.stderr?.match(/[0-9a-f]{8}:3:/g));
 assert.equal(r.status,0);
 const outcome=r.stdout.trim();
 assert.ok(action==='v21-probe'?['NOT_READY','VALIDATED_ONLY'].includes(outcome):action==='analytics'?['EXACT','RESIDUAL'].includes(outcome):outcome==='REQUESTED');
 return {result:['RESIDUAL','NOT_READY'].includes(outcome)?'HOLD':'OBSERVED',action,outcome,deploymentEnabled:false};
}
