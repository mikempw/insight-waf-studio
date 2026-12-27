// Attended testing only. Changes to trust are recovered by restoring BOTH
// reserved VM snapshots. No credentials or arbitrary commands in MCP requests.
import {spawnSync} from 'node:child_process';
import {isIPv4} from 'node:net';
import assert from 'node:assert/strict';
import {priority} from './rc32-live.mjs';
import {change,undo} from './rc49-service.mjs';


const commands=['ltm','interfaces','trust','group','bootstrap','sync','service','priority','inverse','handoff','remove','inspect'];
const guard=`
set -eo pipefail
unset LC_ALL
umask 077
tmsh -q show sys version | awk '$1=="Version"&&$2=="17.5.1.6"{v++}$1=="Build"&&$2=="0.0.25"{b++}END{exit !(v==1&&b==1)}'
tmsh -q show sys ready |awk '$1~/^(config|license|provision)$/&&$2=="yes"{n++}END{exit n!=3}'
modules=$(tmsh -q list sys provision level|awk '$1=="sys"{m=$3}$1=="level"&&$2!="none"{print m}'|sort|paste -sd,)
me=$(tmsh -q list cm device one-line|awk '/self-device true/{print $3}')
[[ "$me" =~ ^[a-zA-Z0-9_.-]+$ ]] || exit 70
`;
function ssh(args,input,limit=90000){
 const r=spawnSync('/usr/bin/ssh',[...args,'bash -s'],{input:guard+input+'\n',timeout:limit,encoding:'utf8',maxBuffer:65536});
 if(r.status!==0){
  console.error('lab step unconfirmed',r.status,r.stderr?.match(/[0-9a-f]{8}:3:/g));
  throw Error('Inspect both labs before retrying');
 }
 return r.stdout.trim();
}
const single=`
tmsh -q show cm sync-status |grep -Eq '^Status +Standalone$'
[ "$(tmsh -q list cm device one-line | wc -l)" = 1 ]
[ -z "$(tmsh -q -c 'cd /;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list net vlan recursive;list net self recursive')" ]
`;
// The sync state alone did not detect a dissimilar peer. The fixed copy
// experiment requires both TMMs on each VE to have a primary mirror channel.
export function requireMirrors(rows){
 assert.deepEqual(rows,[['connected','connected'],['connected','connected']]);
}
export async function paired(a,b,action,which,secret,disposable=false){
 assert.ok((commands.includes(action)||(disposable===true&&['mirror','mirrored','match'].includes(action)))&&['1','2'].includes(which));
 const i=Number(which),args=i===1?a:b;
 const hosts=[a,b].map(x=>x.at(-1).split('@').at(-1));
 assert.ok(hosts.every(isIPv4)&&hosts[0]!==hosts[1]);
 const names=[a,b].map(x=>ssh(x,'echo "$me"'));
 assert.ok(names[0]!==names[1]&&names.every(x=>/^[a-zA-Z0-9_.-]+$/.test(x)));
 const result={result:'OBSERVED',action,which,deploymentEnabled:false};
 if(action==='ltm'){
  const other=i===1?'asm':'apm';
  ssh(args,single+`
[ "$modules" = ${other},ltm ]
tmsh -q modify sys provision ${other} level none </dev/null
`);
  return {...result,requested:true};
 }
 for(const x of [a,b])ssh(x,'[ "$modules" = ltm ]');
 if(action==='interfaces'){
  ssh(args,single+`
tmsh -q create net vlan /Common/qa_ha_client tag 3290 interfaces add '{' 1.1 '{' untagged '}' '}'
tmsh -q create net vlan /Common/qa_ha_back tag 3291 interfaces add '{' 1.2 '{' untagged '}' '}'
tmsh -q create net self /Common/qa_ha_front_${i} address 198.18.77.${i}/29 vlan /Common/qa_ha_client allow-service none
tmsh -q create net self /Common/qa_ha_sync_${i} address 198.18.78.${i}/29 vlan /Common/qa_ha_back allow-service default
tmsh -q -c "modify cm device /Common/$me configsync-ip 198.18.78.${i} unicast-address { { ip 198.18.78.${i} } }"
tmsh -q list cm device "$me" configsync-ip | grep -Fq 'configsync-ip 198.18.78.${i}'
`);
  return result;
 }
 for(const [n,x] of [a,b].entries())ssh(x,`
tmsh -q list cm device "$me" configsync-ip | grep -Fq 'configsync-ip 198.18.78.${n+1}'
tmsh -q list net self qa_ha_sync_${n+1} | grep -Fq 'address 198.18.78.${n+1}/29'
`);
 if(action==='trust'){
  assert.equal(i,1);
  const fingerprint=ssh(b,"openssl x509 -in /config/httpd/conf/ssl.crt/server.crt -noout -fingerprint -sha1 |cut -d= -f2|tr -d ':'");
  assert.match(fingerprint,/^[A-Fa-f0-9]{40}$/);
  assert.equal(secret,'tty');
  for(const x of [a,b])ssh(x,'[ "$(tmsh -q list cm device one-line|wc -l)" = 1 ]');
  const tty=spawnSync('bash',['-c','read -rs -p "Lab trust password: " pw </dev/tty && printf "%s" "$pw"'],{stdio:['ignore','pipe','inherit'],encoding:'utf8',timeout:90000});
  assert.equal(tty.status,0);
  if(!/^[A-Za-z0-9._-]{8,128}$/.test(tty.stdout))throw Error('Unsupported test secret');
  // TMSH may echo input or return success before both peers converge.
  // Never forward the response. Require exact peer membership on each VE.
  ssh(a,`tmsh -q <<'END' >/dev/null 2>&1
modify cm trust-domain Root ca-devices add { ${hosts[1]} } name ${names[1]} username admin password ${tty.stdout} sha1-fingerprint ${fingerprint}
END
`);
  for(const x of [a,b])ssh(x,`
for n in {1..15}; do
 peers=$(tmsh -q list cm device one-line |awk '{print $3}'|LC_ALL=C sort)
 [ "$peers" = '${[...names].sort().join('\n')}' ] && exit 0
 sleep 1
done
exit 71`);
  return result;
 }
 for(const x of [a,b])ssh(x,`[ "$(tmsh -q list cm device one-line |awk '{print $3}'|LC_ALL=C sort)" = '${[...names].sort().join('\n')}' ]`);
 if(action==='group'){
  assert.equal(i,1);
  ssh(a,`tmsh -q -c 'create cm device-group /Common/qa_ha_pair type sync-failover network-failover enabled auto-sync disabled devices add { /Common/${names[0]} /Common/${names[1]} }'
tmsh -q list cm device-group qa_ha_pair type|grep -q sync-failover`);
  return result;
 }
 for(const x of [a,b])ssh(x,'tmsh -q list cm device-group qa_ha_pair type |grep -q sync-failover');
 if(action==='bootstrap'){
  assert.equal(i,1);
  ssh(a,`
[ -z "$(tmsh -q -c 'cd /;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive')" ]
for group in datasync-device-${names[0]}-dg datasync-global-dg;do
 tmsh -q list cm device-group "$group" one-line |grep -F 'devices { ' |grep -F '${names[0]} { }' |grep -Fq '${names[1]} { }'
 tmsh -q run cm config-sync to-group "$group" </dev/null
done`);
  return {...result,requested:true};
 }
 if(action==='sync'){
  ssh(args,'tmsh -q run cm config-sync to-group /Common/qa_ha_pair </dev/null');
  return {...result,requested:true};
 }

 const status=x=>ssh(x,`
tmsh -q show cm sync-status |grep -Eq '^Status +In Sync$'
tmsh -q show sys failover |awk '$1=="Failover"{print $2}'`);
 const roles=[status(a),status(b)];
 assert.deepEqual([...roles].sort(),['active','standby']);
 const inventory=`tmsh -q -c 'cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive'`;
 if(action==='match'){
  assert.equal(i,1);
  for(const x of [a,b])assert.equal(ssh(x,inventory),'');
  const count=x=>ssh(x,`tmsh -q list sys db provision.tmmcountactual value |awk '$1=="value" {gsub(/"/,"",$2);print $2}'`);
  assert.equal(count(a),'6');
  assert.equal(count(b),'2');
  for(const x of [a,b])ssh(x,`tmsh -q show sys ha-mirror|awk '$1=="traffic-group-1" {if($3!="closed"||$4!="closed")exit 1;n++}END{if(!n)exit 1}'`);
  ssh(a,`
tmsh -q list sys db provision.tmmcount value |grep -Fq 'value "0"'
tmsh -q modify sys db provision.tmmcount value 2 </dev/null`,180000);
  return {...result,requested:true};
 }
 if(action==='mirror'){
  for(const x of [a,b])assert.equal(ssh(x,inventory),'');
  ssh(args,`
tmsh -q show cm sync-status|grep -Eq '^Status +In Sync$'
tmsh -q list cm device "$me" mirror-ip|grep -Eq 'mirror-ip (any6|any|::|0.0.0.0)$'
tmsh -q modify cm device "$me" mirror-ip 198.18.78.${i} </dev/null
tmsh -q list cm device "$me" mirror-ip|grep -Fq 'mirror-ip 198.18.78.${i}'`);
  return {...result,requested:true};
 }
 const hash=(x,peer=false)=>ssh(x,inventory+(peer?" |sed -E '/^    vs-index [0-9]+$/d'":"")+" |sha256sum |cut -d' ' -f1");
 if(action==='inspect'){
  const digests=[hash(a,true),hash(b,true)];
  assert.equal(digests[0],digests[1]);
  return {...result,roles,matched:true,local:[hash(a),hash(b)],digest:digests[0]};
 }
 assert.equal(roles[i-1],'active');
 const standby=i===1?b:a;
 const expected=hash(args);
 assert.match(expected,/^[a-f0-9]{64}$/);
 assert.equal(hash(standby,true),hash(args,true));
 const guardActive=`
tmsh -q show cm sync-status|grep -Eq '^Status +In Sync$'
tmsh -q show sys failover|grep -q '^Failover active'
test "$(${inventory}|sha256sum|cut -d' ' -f1)" = '${expected}'
`;
 const before=ssh(args,inventory);
 if(disposable===true&&(action==='mirrored'||(action==='handoff'&&/\n    mirror enabled\n/.test(before)))){
  requireMirrors([a,b].map(x=>ssh(x,`tmsh -q show sys ha-mirror |awk '$1=="traffic-group-1"{print $3}'`).split('\n')));
 }
 if(action==='service'||action==='mirrored'){
  assert.equal(before,'');
  const add=priority.slice(4).map(c=>c.replace('qa_client','qa_ha_client'));
  if(action==='mirrored'){
   for(const [n,x] of [a,b].entries())ssh(x,
    'tmsh -q list cm device "$me" mirror-ip|grep -Fq "mirror-ip 198.18.78.'+(n+1)+'"');
   // The return path must follow the active unit across a handoff.
   add.unshift('create net self /Common/qa_ha_float address 198.18.78.6/29 vlan /Common/qa_ha_back allow-service none traffic-group /Common/traffic-group-1');
   add[add.length-1]+=' mirror enabled';
  }
  ssh(args,guardActive+add.map(c=>"tmsh -q -c '"+c+"' </dev/null").join('\n'));
  return {...result,requested:true};
 }
 const check=before.match(/^(?:ltm [^\n]+)/gm)??[];
 assert.deepEqual(check.map(s=>s.split(' ')[2]).sort(),['Common/198.18.77.3','Common/qa_backend_a','Common/qa_backend_b','Common/qa_origin','Common/qa_vip'].sort());
 if(action==='handoff'){
  ssh(args,guardActive+"tmsh -q run sys failover standby </dev/null");
  return {...result,requested:true};
 }
 const normalized=s=>s.replace(/(Common\/qa_backend_b:(?:pcsync-https|8443) \{[^}]*?priority-group )15\n/,(_,prefix)=>prefix+'5\n');
 if(action==='priority'||action==='inverse'){
  const inverse=action==='inverse';
  assert.equal(normalized(before)!==before,inverse);
  ssh(args,guardActive+"tmsh -q -c '"+(inverse?undo:change)+"' </dev/null");
  const after=ssh(args,inventory);
  assert.notEqual(after,before);
  assert.equal(normalized(after),normalized(before));
  return {...result,exactDelta:true};
 }
 assert.equal(action,'remove');
 assert.equal(before,normalized(before));
 const remove=['virtual qa_vip','pool qa_origin','node qa_backend_b','node qa_backend_a'].map(item=>"tmsh -q delete ltm "+item+" </dev/null");
 if(disposable===true&&/\n    mirror enabled\n/.test(before)){
  ssh(args,"tmsh -q list net self qa_ha_float|grep -Fq 'address 198.18.78.6/29'");
  remove.push('tmsh -q delete net self qa_ha_float </dev/null');
 }
 ssh(args,guardActive+remove.join('\n'));
 return {...result,requested:true};
}
