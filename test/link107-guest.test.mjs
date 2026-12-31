// Local synthetic protocol tests only. Never enroll a target, read a guest
// file, substitute a public receipt or call the appliance.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {linkTrialScope} from '../lib/link107-qualification.mjs';
import {link107,linkTrialInventory,linkSaved107} from '../lib/link107-inventory.mjs';
import {link107 as fixture,linkTrialInventory as lab} from './link107-inventory.mjs';
import {link107Guest} from '../lib/file107-guest.mjs';
import {pairedRows,pairedShell,pairedUndo} from '../lib/paired107.mjs';
import {builder} from './temporal-attended.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const base='sys global-settings {\n    hostname local.invalid\n}\n';
const datacenter='gtm datacenter qa_dc {\n    description qa\n}\n';
const link='gtm link qa_link {\n    datacenter qa_dc\n    monitor bigip_link\n    router-addresses {\n        192.0.2.36 { }\n    }\n}\n';
const objects=(datacenter+link).replaceAll(' qa_',' Common/qa_').replace(' bigip_link',' Common/bigip_link');
const post=base+objects;
const header='#TMSH-VERSION: 17.5.1.6\n\n';
const savedBaseline=header+base;
const savedPost=header+objects.replaceAll('Common/','/Common/')+base;
const levels='afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb'.split(' ').map(name=>
 'sys provision '+name+' {\n    level '+(['gtm','ltm'].includes(name)?'nominal':'none')+'\n}\n').join('');
const peers=saved=>hash(hash('ltm')+' '+hash('saved')+' '+hash(saved))+' '+hash('network');
const snapshot=data=>'17.5.1.6 0.0.25 nominal Standalone '+hash(data)+' '+peers(data===post?savedPost:savedBaseline);
const change='studio-file107-link';
const {create:merge,remove:undo}=link107;
const rows=pairedRows([change]);
const plan={format:2,change,undo,original:snapshot(base),changed:snapshot(post),untouched:hash(savedBaseline)};
const make=await builder();

test('the link controller exactly matches the lab ownership guard and two-object declaration',()=>{
 assert.deepEqual(link107,fixture);
 assert.equal(linkTrialInventory(),lab());
 assert.equal(linkTrialScope,detachedLifecycleScope('link'));
 assert.deepEqual(pairedUndo(rows),undo.split('\n'));
 assert.equal(pairedRows([merge]),null);
 assert.equal(pairedRows([change,change]),null);
 assert.throws(()=>pairedShell([{...rows[0],merge:merge.trim()}]));
 assert.throws(()=>link107Guest('link'));
 assert.ok(pairedShell(rows).includes(link107Guest()));
 const review=make('review',plan,rows);
 assert.ok(review.indexOf('link_saved(){')<review.indexOf('first=$(snapshot)'));
 assert.equal(review.split('link_saved(){').length,2);
 assert.ok(review.includes('templates107=$(link_saved) || return 1'));
 assert.ok(review.includes('link_submit_guard "$@" && send_line'));
});

test('a failed autosave wait aborts both persistence and recovery immediately',{skip},()=>{
 const inventory=linkTrialInventory(),start=inventory.indexOf('link_persisted(){');
 assert.ok(start>0);
 const input=inventory.slice(start)+`
link_original=before
link_checkpoint=after
link_saved(){ printf %s "$stub_value"; }
sleep(){ [[ $1 == 2 ]] || exit 99; echo delay;return 1; }
stub_value=before
link_persisted && exit 91
stub_value=after
link_recovered && exit 92
[[ $link_checkpoint = after ]]
`;
 const result=spawnSync(bash,['--noprofile','--norc'],{input,encoding:'utf8',windowsHide:true,timeout:5000});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
 assert.equal(result.stdout,'delay\ndelay\n');
});

// Stub both missing-object codes only in this private synthetic script.
// The two different values prove that neither result can stand in for the other.
function program(action){
 const guest=make(action,plan,rows);
 const parts=guest.split('\nformat=2\n');
 assert.equal(parts.length,2);
 assert.ok(parts[1].startsWith('interface_refs='));
 const synthetic=(linkSaved107()+'format=2\n'+parts[1])
  .replace(/^file107_missing=.*$/m,"file107_missing='REJECTED 01000001:3'")
  .replace(/^file107_missing_dc=.*$/m,"file107_missing_dc='REJECTED 01000002:3'")
  .replaceAll('/config/bigip_gtm.conf','./gtm')
  .replaceAll('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c');
 return synthetic;
}
const record=held=>Buffer.from('STUDIO107 link gtm,ltm '+(held?'PRESENT':'ABSENT')+' COMPLETE\n').toString('base64');
const opening=held=>['INFO fixture '+plan.untouched,record(held)];
const applied=['APPLIED '+plan.changed,record(true),'REVERSIBLE'];
const verified=['absent-link','absent-dc','verify'];
const creation=[...verified,'verify','apply','inverse'];
function run(cwd,action,commands,fault,status,events,output,retained){
 const fields={base,post,link,datacenter,savedBaseline,savedPost,levels,merge,undo,link_delete:undo.split('\n')[0],dc_delete:undo.split('\n')[1],fault,commands,
  partial:snapshot(base+datacenter.replace(' qa_',' Common/qa_')),
  before:plan.original,after:plan.changed,first:action==='rollback'?plan.changed:plan.original};
 const values=Object.entries(fields).map(([k,v])=>{
  assert.ok(!v.includes("'"));
  return k+"='"+v+"'";
 });
 const input=[...values,stub,program(action)+' <<< "$commands"',''].join('\n');
 const r=spawnSync(bash,['--noprofile','--norc'],{cwd,input,encoding:'utf8',windowsHide:true,timeout:60000,
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'}});
 assert.ifError(r.error);
 const context=[action,fault,r.status,r.stdout,r.stderr].join(' ');
 assert.equal(r.status,status,context);
 if(status===0)assert.equal(readFileSync(join(cwd,'gtm'),'utf8'),retained?savedPost:savedBaseline);
 if(fault==='partial')assert.equal(readFileSync(join(cwd,'retained'),'utf8'),'datacenter');
 assert.equal(r.stderr,'',context);
 assert.equal(r.stdout,output.map(line=>line+'\n').join(''),context);
 assert.equal(readFileSync(join(cwd,'events'),'utf8'),events.map(e=>e+'\n').join(''),context);
 assert.deepEqual(readdirSync(cwd).sort(),['events',...(fault==='absent'?[]:['gtm']),...(retained?['retained']:[])],context);
}
function scenario(name,steps){
 test(name,{skip},()=>{
  const cwd=mkdtempSync(join(tmpdir(),'studio-link107-'));
  try{steps((...args)=>run(cwd,...args))}
  finally{rmSync(cwd,{recursive:true,force:true})}
 });
}
scenario('Link review cannot run APPLY or submit a partial declaration',step=>{
 step('review','CLOSE','',0,verified,[...opening(false),'READY','CLOSED'],false);
 step('review','APPLY','',94,verified,[...opening(false),'READY'],false);
});
scenario('Link rollback restores after retention and blocks unsafe deletion or lost GTM state',step=>{
 step('deploy','APPLY\nRETAIN','',0,creation,[...opening(false),'READY',...applied,'RETAINED'],true);
 step('rollback','RESTORE','absent',81,[],[],true);
 for(const fault of ['gtm','saved','datacenter','link','root','levels','lc-active','lc-missing','monitor','router','gtm-monitor','gtm-router','gtm-header','gtm-extra'])
  step('rollback','RESTORE',fault,82,[],[],true);
 step('rollback','RESTORE','late',94,['inverse','inverse'],[...opening(true),'READY'],true);
 step('rollback','RESTORE\nCONFIRM','',0,['inverse','inverse','delete'],[...opening(true),'READY','DETACHED','RESTORED'],false);
});
scenario('Delayed GTM saves are checked on apply and recovery, including the settling interval',step=>{
 step('deploy','APPLY\nRESTORE\nCONFIRM','delayed',0,[...creation,'inverse','delete'],
  [...opening(false),'READY',...applied,'DETACHED','RESTORED'],false);
 step('deploy','APPLY\nRESTORE\nCONFIRM','settling',94,[...creation,'inverse','delete'],
  [...opening(false),'READY',...applied],false);
});
scenario('A missing or foreign GTM autosave cannot be retained',step=>{
 step('deploy','APPLY\nRETAIN','no-autosave',89,[...verified,'verify','apply'],[...opening(false),'READY'],true);
});
scenario('GTM drift during persistence cannot be retained',step=>{
 step('deploy','APPLY\nRETAIN','new-sibling',89,[...verified,'verify','apply'],[...opening(false),'READY'],true);
});
scenario('A stale saved link after removal withholds confirmation',step=>{
 step('deploy','APPLY\nRESTORE\nCONFIRM','stale',94,[...creation,'inverse','delete'],[...opening(false),'READY',...applied],false);
});
scenario('A dropped link channel undoes both objects without retaining a temp file',step=>{
 step('deploy','APPLY','',93,[...creation,'inverse','delete'],[...opening(false),'READY',...applied],false);
});
scenario('Link removal of only one object cannot produce a restoration receipt',step=>{
 step('deploy','APPLY\nRESTORE\nCONFIRM','partial',94,[...creation,'inverse','delete'],[...opening(false),'READY',...applied],true);
});
scenario('Foreign link payload, reversed dependency order, wrong absence verdict or tampered bytes block submission',step=>{
 for(const fault of ['payload','inverse','missing','missing-dc','tamper']){
  const events={payload:[],inverse:[],missing:['absent-link'],'missing-dc':['absent-link','absent-dc'],tamper:verified}[fault];
  step('deploy','APPLY\nRETAIN',fault,85,events,[...opening(false),'FORWARD'],false);
 }
 step('deploy','APPLY\nRETAIN','verify-again',88,[...verified,'verify'],[...opening(false),'READY'],false);
});

const stub=String.raw`
set -uo pipefail
mode=PTY
verb=
boot=fixture
: >events
if [[ -e retained ]];then
 printf '%s' "$savedPost" >gtm
 case "$fault" in
  absent) rm -- gtm ;;
  gtm) printf drift >gtm ;;
  gtm-monitor) printf '%s' "$savedPost" | sed 's/bigip_link/other_link/' >gtm ;;
  gtm-router) printf '%s' "$savedPost" | sed 's/192.0.2.36/192.0.2.37/' >gtm ;;
  gtm-header) printf '%s' "$savedPost" | sed '/^$/d' >gtm ;;
  gtm-extra) printf 'gtm region /Common/extra { }\n' >>gtm ;;
 esac
else printf '%s' "$savedBaseline" >gtm;fi
sleep(){
 if [[ $1 == 15 ]];then
  if [[ $fault == settling ]];then printf drift >gtm;fi
 elif [[ $1 == 2 ]];then
  if [[ $fault == delayed ]];then
   if [[ -e retained ]];then printf '%s' "$savedPost" >gtm
   else printf '%s' "$savedBaseline" >gtm;fi
  fi
 else return 1;fi
}
digest(){ command sha256sum | cut -c1-64; }
scoped_ltm(){ printf ltm; }
sha256sum(){
 case "$*" in
  '/config/bigip.conf /config/bigip_base.conf')
   if [[ $fault == saved ]];then printf drift;else printf saved;fi ;;
  *) return 1 ;;
 esac
}
mktemp(){ [[ "$*" == /var/tmp/studio.XXXXXXXX ]] && command mktemp ./studio.XXXXXXXX; }
snapshot(){
 if [[ -s retained ]];then echo "$partial"
 elif [[ -e retained ]];then echo "$after"
 else echo "$before";fi
}
guard_submission(){
 if [[ $fault == payload ]];then forward=("$merge$merge");fi
 if [[ $fault == inverse ]];then reverse=("$dc_delete" "$link_delete");fi
 [[ $(snapshot) == "$expected" ]]
}
wait_monitors(){ return 0; }
interactive_check(){
 if [[ -e retained ]];then
  [[ $# == 2 && $1 == "$link_delete" && $2 == "$dc_delete" ]] || return 1
  echo inverse >>events
  echo CLEAN
 elif [[ $# == 1 && $1 == "$link_delete" ]];then
  echo absent-link >>events
  if [[ $fault == missing ]];then echo CLEAN;else echo 'REJECTED 01000001:3';fi
 elif [[ $# == 1 && $1 == "$dc_delete" ]];then
  echo absent-dc >>events
  if [[ $fault == missing-dc ]];then echo 'REJECTED 01000001:3';else echo 'REJECTED 01000002:3';fi
 else return 1;fi
}
commit_plan(){
 [[ -e retained ]] || return 1
 if [[ $fault == late ]];then printf drift >gtm;fi
 link_submit_guard "$@" || return 1
 echo delete >>events
 if [[ $fault == partial ]];then printf datacenter >retained;else rm -- retained || return 1;fi
 if [[ $fault != stale && $fault != delayed ]];then printf '%s' "$savedBaseline" >gtm;fi
 echo CLEAN
}
timeout(){ [[ "$1 $2 $3 $4" = "-k 1 30 tmsh" ]] || return 1; shift 4; tmsh "$@"; }
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q list sys provision level'|'-q -c list sys provision level')
   if [[ $fault == lc-active ]];then printf '%s' "$levels" | sed '/^sys provision lc /,+1s/level none/level nominal/'
   elif [[ $fault == lc-missing ]];then printf '%s' "$levels" | sed '/^sys provision lc /,+2d'
   else printf '%s' "$levels";fi
   if [[ $fault == levels ]];then printf 'sys provision asm {\n    level nominal\n}\n';fi ;;
  '-q -c cd /Common; list gtm datacenter')
   if [[ -e retained && $fault != datacenter ]];then printf '%s' "$datacenter";fi ;;
  '-q -c cd /Common; list gtm link')
   if [[ -e retained && $fault == monitor ]];then printf '%s' "$link" | sed 's/bigip_link/other_link/'
   elif [[ -e retained && $fault == router ]];then printf '%s' "$link" | sed 's/192.0.2.36/192.0.2.37/'
   elif [[ -e retained && $fault != link ]];then printf '%s' "$link";fi ;;
  '-q -c cd /; list recursive')
   if [[ -e retained && $fault != root ]];then printf '%s' "$post";else printf '%s' "$base";fi ;;
  '-q -c cd /; list net vlan recursive; list net route-domain recursive; list net self recursive') printf network ;;
  '-q load sys config verify merge file '*)
   [[ $# == 8 && $8 == ./studio.* && ! -e retained ]] && cmp -s "$8" <(printf '%s' "$merge") || return 1
   echo verify >>events
   if [[ $fault == tamper ]];then printf change >>"$8";fi
   if [[ $fault == verify-again && $verb == APPLY ]];then return 1;fi
   echo "Validating configuration... $8" ;;
  '-q load sys config merge file '*)
   [[ $# == 7 && $7 == ./studio.* && ! -e retained ]] && cmp -s "$7" <(printf '%s' "$merge") || return 1
   echo apply >>events
   : >retained
   if [[ $fault != no-autosave && $fault != delayed ]];then printf '%s' "$savedPost" >gtm;fi
   if [[ $fault == new-sibling ]];then printf 'gtm region /Common/extra { }\n' >>gtm;fi
   echo "Loading configuration... $7" ;;
  *) return 1 ;;
 esac
}
`;
