// Synthetic guest only. No SSH, service traffic or authorization.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {udp107,udpInventory107} from '../lib/udp107-inventory.mjs';
import {udp107 as trial,udpInventory107 as trialInventory} from './udp107-inventory.mjs';
import {udpTrialScope} from '../lib/udp107-qualification.mjs';
import {udpLifecycleFixture} from './udp107-lifecycle.mjs';
import {pairedRows,pairedUndo} from '../lib/paired107.mjs';
import {builder} from './temporal-attended.mjs';

const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const vlan='net vlan Common/studio_client {\n    if-index 234\n    tag 71\n}\n';
const base='sys global-settings {\n    hostname local.invalid\n}\n'+vlan;
const local='gtm listener studio_dns_udp {\n'+[
 'address 192.0.2.53','ip-protocol udp','port domain','profiles { dns { } udp { } }',
 'translate-address disabled','translate-port disabled','vlans { studio_client }','vlans-enabled'
].map(s=>'    '+s+'\n').join('')+'}\n';
const owned=local.replace(/ (studio_dns_udp|dns|udp|studio_client) (?=[{}])/g,' Common/$1 ');
const virtual='ltm virtual Common/studio_dns_udp {\n'+[
 'creation-time 2026-12-30:19:00:00','destination Common/192.0.2.53:domain','ip-protocol udp',
 'last-modified-time 2026-12-30:19:00:00','mask 255.255.255.255','profiles { Common/dns { } Common/udp { } }',
 'serverssl-use-sni disabled','source 0.0.0.0/0','translate-address disabled','translate-port disabled',
 'vlans { Common/studio_client }','vlans-enabled','vs-index 1'
].map(s=>'    '+s+'\n').join('')+'}\n';
const address='ltm virtual-address Common/192.0.2.53 {\n    address 192.0.2.53\n    inherited-traffic-group true\n'+
 '    mask 255.255.255.255\n    traffic-group Common/traffic-group-1\n}\n';
const post=base+owned+virtual;
const saved='#TMSH-VERSION: 17.5.1.6\n\ngtm global-settings general {\n    synchronization no\n}\n';
const provision='afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb'.split(' ').map(id=>
 'sys provision '+id+' {\n    level '+(['gtm','ltm'].includes(id)?'nominal':'none')+'\n}\n').join('');
const peers=(ltm,va)=>hash(hash(hash(ltm)+' '+hash(va))+' '+hash('base')+' '+hash(saved))+' '+hash('network');
const snapshot=(raw,ltm,va)=>'17.5.1.6 0.0.25 nominal Standalone '+hash(raw)+' '+peers(ltm,va);
const {change,undo}=udp107;
const rows=pairedRows([change]);
const plan={format:2,change,undo,original:snapshot(base,'hostname',''),changed:snapshot(post,virtual,address),untouched:hash(saved)};
const make=await builder();

test('the UDP guest pins the exact lab readback guard and contains no VLAN changes or service bundle',()=>{
 assert.deepEqual(udp107,trial);
 assert.equal(udpInventory107(),trialInventory());
 assert.equal(udpTrialScope,udpLifecycleFixture());
 assert.deepEqual(pairedUndo(rows),[undo]);
 assert.throws(()=>make('deploy',{...plan,format:1},rows));
 assert.throws(()=>make('rollback',{...plan,undo:undo+'\n'+udp107.unvlan},rows));
 for(const action of ['inspect','review','deploy','rollback']){
  const code=make(action,plan,rows);
  assert.ok(code.includes('udp_submit_guard "$@" && send_line'));
  assert.ok(code.indexOf('udp_gtm(){')<code.indexOf('first=$(snapshot)'));
  assert.ok(code.includes('templates107=$(udp_gtm) || return 1'));
  assert.ok(code.includes('ltm=$(udp_ltm_snapshot) || return 1'));
  assert.ok(code.includes('udp_read saved empty "$udp_original"'));
  assert.doesNotMatch(code,/udp_wait|udp_checkpoint/);
  assert.doesNotMatch(code,/create net vlan |delete net vlan |save sys config|modify sys provision|qa_dns_tcp/);
  if(!skip)assert.equal(spawnSync(bash,['--noprofile','--norc','-n'],{input:code,encoding:'utf8'}).status,0);
 }
});

// Replace the missing DNS profile control in this private test shell only.
function program(action){
 const parts=make(action,plan,rows).split('\nformat=2\n');
 assert.equal(parts.length,2);
 const extra=parts[0].match(/udp_ltm_snapshot\(\) \([\s\S]+?\n\)\n/);
 assert.ok(extra);
 return (udpInventory107()+'\n'+extra[0]+'format=2\n'+parts[1])
  .replace(/^udp_missing=.*$/m,"udp_missing='REJECTED 01020036:3'")
  .replaceAll('/config/bigip_gtm.conf','./gtm')
  .replaceAll('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c');
}
function scenario(name,steps){
 test(name,{skip},()=>{
  const cwd=mkdtempSync(join(tmpdir(),'studio-udp-guest-'));
  function run(action,commands,fault,status,events,retained=false){
   const fields={base,local_data:local,post,vlan,saved,virtual,va_data:address,provision,change,undo,fault,commands,
    before:plan.original,after:plan.changed,first:action==='rollback'?plan.changed:plan.original};
   const values=Object.entries(fields).map(([k,v])=>{assert.ok(!v.includes("'"));return k+"='"+v+"'"});
   const input=[...values,stub,program(action)+' <<< "$commands"',''].join('\n');
   const r=spawnSync(bash,['--noprofile','--norc'],{cwd,input,encoding:'utf8',windowsHide:true,timeout:110000,
    env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'}});
   assert.ifError(r.error);
   const label=[action,fault,r.status,r.stdout,r.stderr].join(' ');
   assert.equal(r.status,status,label);
   assert.equal(r.stderr,'',label);
   assert.equal(readFileSync(join(cwd,'events'),'utf8'),events,label);
   assert.deepEqual(readdirSync(cwd).sort(),['events','gtm',...(retained?['retained']:[])],label);
   if(!status){
    const record=present=>Buffer.from('STUDIO107 udp gtm,ltm '+(present?'PRESENT':'ABSENT')+' COMPLETE\n').toString('base64');
    const out=['INFO fixture '+plan.untouched,record(action==='rollback')];
    if(action!=='inspect')out.push('READY');
    if(action==='deploy')out.push('APPLIED '+plan.changed,record(true),'REVERSIBLE');
    if(retained)out.push('RETAINED');
    else if(action==='deploy'||action==='rollback')out.push('DETACHED','RESTORED');
    else out.push('CLOSED');
    assert.equal(r.stdout,out.join('\n')+'\n',label);
    assert.equal(readFileSync(join(cwd,'gtm'),'utf8'),saved);
   }else assert.doesNotMatch(r.stdout,/RETAINED|RESTORED/);
  }
  try{steps(run)}finally{rmSync(cwd,{recursive:true,force:true})}
 });
}

scenario('inspection, separate absence and review cannot execute a listener',run=>{
 run('inspect','','',0,'');
 run('review','CLOSE','',0,'NF');
 run('review','APPLY','',94,'NF');
 run('deploy','APPLY','wrong-control',85,'N');
 run('deploy','APPLY','wrong-command',85,'');
});
scenario('static saved files, generated virtual and address, independent rollback and strict drift checks',run=>{
 run('deploy','APPLY\nRETAIN','',0,'NFCI',true);
 for(const fault of ['lc','extra','unknown','vlan','interface','self','profile','network','base','sibling','local','saved','gtm',
  'node','hostname','scoped','missing-virtual','virtual-field','missing-va','foreign-va','va-field','va-partial','va-spacing'])
  run('rollback','RESTORE',fault,82,'',true);
 run('rollback','RESTORE','inverse',84,'I',true);
 run('rollback','RESTORE','late',94,'II',true);
 run('rollback','RESTORE\nCONFIRM','',0,'IIX');
});
scenario('an unknown saved listener halts retention and does not trigger a blind delete',run=>{
 run('deploy','APPLY\nRETAIN','foreign-save',89,'NFC',true);
});
scenario('leftover virtual address blocks restoration after deletion',run=>{
 run('deploy','APPLY\nRESTORE\nCONFIRM','residue',94,'NFCIIX');
});
scenario('retention rejects a late GTM save even if running objects still match',run=>{
 run('deploy','APPLY\nRETAIN','late-save',89,'NFC',true);
});
scenario('late GTM drift after listener deletion withholds the release receipt',run=>{
 run('deploy','APPLY\nRESTORE\nCONFIRM','rewritten',94,'NFCIIX');
});
scenario('loss after apply restores the exact retained listener only once',run=>{
 run('deploy','APPLY','',93,'NFCIIX');
});

const stub=String.raw`
set -uo pipefail
mode=PTY
verb=
boot=fixture
: >events
printf '%s' "$saved" >gtm
if [[ $fault = saved ]];then printf '%s' "$local_data" >>gtm;fi
if [[ $fault = gtm ]];then printf '\n' >>gtm;fi
digest(){ command sha256sum | cut -c1-64; }
check_lock(){ return 0; }
scoped_ltm(){
 if [[ ! -e retained ]];then printf hostname
 elif [[ $fault = scoped ]];then printf '%s' "$virtual" | sed 's/vs-index 1/vs-index 2/'
 else printf '%s' "$virtual";fi
}
sha256sum(){
 [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] || return 1
 if [[ $fault = base ]];then printf drift;else printf base;fi
}
snapshot(){ if [[ -e retained ]];then echo "$after";else echo "$before";fi; }
guard_submission(){
 if [[ $fault = wrong-command ]];then forward=("$change extra");fi
 [[ $(snapshot) = "$expected" ]]
}
wait_monitors(){ return 0; }
sleep(){
 if [[ $1 = 15 && $fault = late-save && -e retained ]];then printf '\n' >>gtm
 elif [[ $1 = 15 && $fault = rewritten ]] && grep -q X events;then printf '\n' >>gtm
 elif [[ $1 != 15 && $1 != 2 ]];then return 1
 fi
}
interactive_check(){
 [[ $# = 1 ]] || return 1
 if [[ -e retained ]];then
  [[ "$1" = "$undo" ]] || return 1
  printf I >>events
  if [[ $fault = inverse ]];then echo INCONCLUSIVE;else echo CLEAN;fi
 elif [[ "$1" = 'create gtm listener /Common/studio_dns_udp address 192.0.2.53 port 53 ip-protocol udp profiles add { /Common/qa_missing { } /Common/udp { } } vlans add { /Common/studio_client } vlans-enabled' ]];then
  printf N >>events
  if [[ $fault = wrong-control ]];then echo CLEAN;else echo 'REJECTED 01020036:3';fi
 elif [[ "$1" = "$change" ]];then printf F >>events;echo CLEAN
 else return 1;fi
}
commit_plan(){
 if [[ $fault = late ]];then printf '\n' >>gtm;fi
 udp_submit_guard "$@" || return 1
 if [[ "$1" = "$change" && ! -e retained ]];then
  : >retained
  printf C >>events
  if [[ $fault = foreign-save ]];then printf '\n' >>gtm;fi
 elif [[ "$1" = "$undo" && -e retained ]];then
  rm -- retained || return 1
  printf X >>events
 else return 1;fi
 echo CLEAN
}
timeout(){ [[ "$1 $2 $4" = "-k 1 tmsh" && ($3 = 15 || $3 = 30) ]] || return 1; shift 4; tmsh "$@"; }
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q list sys provision level')
   if [[ $fault = lc ]];then printf '%s' "$provision" | sed '/^sys provision lc /,+2d'
   else printf '%s' "$provision";fi
   if [[ $fault = extra ]];then printf 'sys provision asm {\n    level nominal\n}\n';fi
   if [[ $fault = unknown ]];then printf 'sys provision unknown {\n    level none\n}\n';fi ;;
  '-q -c cd /; list net vlan recursive; list net route-domain recursive; list net self recursive')
   if [[ $fault = network ]];then printf drift;else printf network;fi ;;
  '-q -c cd /; list net vlan recursive')
   if [[ $fault = interface ]];then printf '%s' "$vlan" | sed 's/tag 71/interfaces { 1.1 { } }/'
   elif [[ $fault = vlan ]];then printf '%s' "$vlan" | sed 's/tag 71/tag 4095/'
   else printf '%s' "$vlan";fi ;;
  '-q -c cd /; list net self recursive; list ltm node recursive; list ltm pool recursive')
   if [[ $fault = self ]];then echo 'net self Common/other { }';fi
   if [[ $fault = node ]];then echo 'ltm node Common/sibling { }';fi ;;
  '-q list sys global-settings hostname')
   if [[ $fault = hostname ]];then printf changed;else printf hostname;fi ;;
  '-q -c cd /; list ltm virtual-address recursive')
   if [[ -e retained && $fault != missing-va ]] || { [[ $fault = residue ]] && grep -q X events; };then
    if [[ $fault = va-field ]];then printf '%s' "$va_data" | sed 's/group-1/group-2/'
    elif [[ $fault = va-spacing ]];then printf '%s' "$va_data" | sed 's/address 192/address  192/'
    else printf '%s' "$va_data";fi
    if [[ $fault = foreign-va ]];then echo 'ltm virtual-address Common/192.0.2.54 { }';fi
    if [[ $fault = va-partial ]];then return 1;fi
   fi ;;
  '-q -c cd /Common; list gtm pool a; list gtm wideip a') ;;
  '-q -c cd /Common; list ltm profile dns dns') [[ "$fault" != profile ]] && echo 'ltm profile dns dns { }' ;;
  '-q -c cd /Common; list ltm profile udp udp') echo 'ltm profile udp udp { }' ;;
  '-q -c cd /Common; list gtm listener')
   if [[ -e retained && $fault != local ]];then printf '%s' "$local_data";fi ;;
  '-q -c cd /; list recursive')
   if [[ ! -e retained ]];then printf '%s' "$base"
   elif [[ $fault = missing-virtual ]];then printf '%s' "$post" | sed '/^ltm virtual /,$d'
   elif [[ $fault = virtual-field ]];then printf '%s' "$post" | sed 's/serverssl-use-sni disabled/serverssl-use-sni enabled/'
   else printf '%s' "$post";fi
   if [[ $fault = sibling ]];then echo 'sys feature sibling { }';fi ;;
  *) return 1 ;;
 esac
}
`;
