// Synthetic file contents and a virtual clock only. No SSH, network,
// controller state or device files are used by these tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {hash} from '../lib/live-verify.mjs';
import {listenerLifecycleProgram} from './listener107-lifecycle.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const code=hash('synthetic GTM restore');
const script=listenerLifecycleProgram({name:'F5BIGIP1',modules:'gtm,ltm',disposableCopy:true,
 target:code,boot:code,saved:code,point:code,running:code,config:code});
function fragment(first,end){
 const i=script.indexOf(first),j=script.indexOf(end,i);
 assert.ok(i>=0&&i===script.lastIndexOf(first)&&j>i);
 return script.slice(i,j).replaceAll('/config/bigip_gtm.conf','gtm.conf');
}
const guard=fragment('gtm_bytes(){','sample(){');
const saved=fragment('link_saved(){','link_checkpoint=');
const digest=fragment('digest() {','scoped_ltm()');
const settle=fragment('gtm_settled(){','sample(){');
const quote=value=>"'"+value.replaceAll("'","'\\''")+"'";
function run(input,expected){
 assert.doesNotMatch(input,/\/config\/|\/usr\/bin\/ssh|\btmsh\b|\bsubmit cli/);
 const cwd=mkdtempSync(join(tmpdir(),'listener107-saved-'));
 try{
  const result=spawnSync(bash,['--noprofile','--norc'],{
   cwd,input:'set -o pipefail\n'+input+'\n',encoding:'utf8',windowsHide:true,timeout:25000
  });
  assert.ifError(result.error);
  assert.equal(result.status,0,result.stderr);
  assert.equal(result.stderr,'');
  assert.deepEqual(result.stdout.trim().split(/\r?\n/),expected);
 }finally{rmSync(cwd,{recursive:true,force:true})}
}

const header='#TMSH-VERSION: 17.5.1.6\n\n';
const settings='gtm global-settings general {\n    synchronization no\n}\n';
const before=header+settings;
const pool='gtm pool a /Common/qa_dnspool {\n    fallback-ip 198.18.77.3\n    load-balancing-mode fallback-ip\n}\n';
const listener='gtm listener /Common/qa_dns_udp {\n    address 198.18.77.6\n    ip-protocol udp\n}\n';
const withPool=before+pool;
const retained=withPool+listener;
const init=[digest,saved,guard,'baseline='+quote(before),'with_pool='+quote(withPool),'retained='+quote(retained),
 'printf %s "$baseline" >gtm.conf || exit 2',
 'link_checkpoint=$(link_saved) && original_gtm=$(gtm_bytes) && gtm_equal || exit 3',
 '[[ $original_gtm = '+hash(before)+' ]] || exit 4'].join('\n');

test('file checks preserve the header, every blank line and the terminal newline',{skip},()=>{
 const drift=[
  settings,header,header.replace('17.5.1.6','17.5.1.5')+settings,
  before.replace('\n\n','\n'),before.replace('\n\n','\n\n\n'),
  before.replace('\n\n','\n \n'),before.slice(0,-1),before+'\n',
  before.replace('synchronization no','synchronization yes'),withPool,retained
 ];
 run([init,...drift.map((bytes,i)=>
  'printf %s '+quote(bytes)+' >gtm.conf || exit 5\nif gtm_equal;then exit '+(20+i)+';fi'),
  'printf %s "$baseline" >gtm.conf && gtm_equal || exit 6',
  'link_checkpoint=stale; if gtm_equal;then exit 7;fi',
  'link_checkpoint=$(link_saved) && mv gtm.conf missing.conf || exit 8',
  'if gtm_equal;then exit 9;fi',
  'echo COMPLETE'
 ].join('\n'),['COMPLETE']);
});

test('delayed GTM saves can cross two snapshots before the original bytes settle',{skip},()=>{
 run(init+String.raw`
state(){ [[ "$1" = EMPTY ]]; }
sleep(){
 elapsed=$(( elapsed + $1 ))
 case "$elapsed" in
  6) printf %s "$with_pool" >gtm.conf ;;
  12) printf %s "$baseline" >gtm.conf ;;
  27) if [[ "$drift" = yes ]];then printf '%s\n' "$baseline" >gtm.conf;fi ;;
 esac
 return 0
}
for drift in no yes;do
 elapsed=0
 printf %s "$retained" >gtm.conf || exit 10
 if gtm_settled;then verdict=MATCH;else verdict=HOLD;fi
 echo "$elapsed $verdict"
done
`,['27 MATCH','27 HOLD']);
});

test('each polling gap and quiet interval must complete under the running-state guard',{skip},()=>{
 const cases=[
  ['ready',0,15,'MATCH'],['first',1,18,'MATCH'],['measured',12,27,'MATCH'],
  ['next',13,30,'MATCH'],['last',33,48,'MATCH'],['timeout',34,36,'HOLD'],
  ['running',12,6,'HOLD'],['late',12,27,'HOLD'],['lost-wait',12,3,'HOLD'],['lost-quiet',0,15,'HOLD']
 ];
 run(settle+String.raw`
state(){
 [[ "$1" = EMPTY ]] || return 1
 [[ "$fault" != running || "$elapsed" -lt 6 ]] && [[ "$fault" != late || "$elapsed" -lt 27 ]]
}
gtm_equal(){ (( elapsed>=delay )); }
sleep(){
 elapsed=$(( elapsed + $1 ))
 [[ "$fault" != lost-wait || "$1" != 3 ]] && [[ "$fault" != lost-quiet || "$1" != 15 ]]
}
exercise(){
 local fault=$1 delay=$2 elapsed=0 verdict
 if gtm_settled;then verdict=MATCH;else verdict=HOLD;fi
 echo "$fault $elapsed $verdict"
}
`+cases.map(([name,n])=>'exercise '+name+' '+n).join('\n'),cases.map(([name,,elapsed,verdict])=>name+' '+elapsed+' '+verdict));
});
