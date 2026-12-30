// Every device read and commit is a local stub. The fixture describes a
// candidate shape for the first trial, never a recorded appliance outcome.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {link107,linkInventory,routingCommands,routingProfile} from './link107-inventory.mjs';
import {routingProgram,routingFixture} from './module106-provision.mjs';
import {routingScope,routingTarget} from './module106-grant.mjs';
import {detachedLifecycleProgram,detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {remedyCases} from './remedy107.mjs';
import {saveTarget,saveScope} from './routing107-save.mjs';
const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const before='sys global-settings {\n    hostname lc.invalid\n}\n';
const dc='gtm datacenter Common/qa_dc {\n    description qa\n}\n';
const link='gtm link Common/qa_link {\n    datacenter Common/qa_dc\n    monitor Common/bigip_link\n    router-addresses {\n        192.0.2.36 { }\n    }\n}\n';
const post=before+dc+link;
const refs=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),
 running:hash('original'+i),boot:hash('boot'+i),saved:hash('saved'+i),config:hash('config'+i),point:hash('point'+i)}));
const copy=i=>({...refs[i],running:hash(before),boot:hash('temp'+i),point:hash('point-copy'+i),
 config:hash('config-copy'+i),disposableCopy:true});
const routing=i=>({...copy(i),modules:routingProfile,saved:hash('saved')});
const binding={inventory:hash('inventory'),journalDigest:hash('journal'),pair:refs.map((r,i)=>[r.target,hash('scope'+i)])};
const grant=(ref,step,fixture)=>({scope:'workflow94',schema:1,binding,code:hash('code'),
 issued:100000,expires:1200000,service:'qa_origin/priority/5-15-5',deploymentEnabled:false,disposableCopies:false,
 references:refs,moduleTrial:ref,wizardFixture:routingScope(ref.name.slice(-1),step,ref,fixture)});
const batch=commands=>"('"+commands.join("' '")+"')";
for(const [i,side] of ['1','2'].entries()){
 test('slot '+side+' uses the GTM-only routing change in both directions, on an isolated copy only',()=>{
  const {forward,inverse}=routingCommands(side,'routing-provision');
  const prior=refs[i].modules.split(',')[0];
  assert.deepEqual(forward,['modify sys provision '+prior+' level none','modify sys provision gtm level nominal']);
  assert.deepEqual(inverse,['modify sys provision gtm level none','modify sys provision '+prior+' level nominal']);
  for(const [step,ref,changes,undo] of [['routing-provision',copy(i),forward,inverse],['routing-restore',routing(i),inverse,forward]]){
   const code=routingProgram(ref,step);
   const fixture=routingFixture(ref,step);
   assert.equal(hash(code),fixture);
   assert.ok(code.includes('forward='+batch(changes)+'\ninverse='+batch(undo)));
   assert.match(code,/commit_copy\(\) \(\n  \(\( \$# == 2 \)\)/);
   assert.doesNotMatch(code,/load sys config|save sys config|reboot/);
   const permission=grant(ref,step,fixture);
   assert.deepEqual(routingTarget(permission,side,step,fixture),ref);
   assert.throws(()=>routingTarget(permission,side,'link-lifecycle',fixture));
   assert.throws(()=>routingTarget({...permission,cleanup:true},side,step,fixture));
   assert.throws(()=>routingProgram({...ref,disposableCopy:false},step));
   assert.throws(()=>routingProgram({...ref,modules:'lc,ltm'},step));
   const raw=Buffer.from(JSON.stringify(permission));
   const next={...ref,modules:step==='routing-provision'?routingProfile:refs[i].modules,running:hash('next')};
   const save={...permission,issued:130000,moduleTrial:next,routingIssued:permission.issued,routingRequest:hash(raw),
    wizardFixture:saveScope(side,next,hash(raw))};
   const value={result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:ref.modules,requested:next.modules,
    forward:hash(changes.join('\n')),inverse:hash(undo.join('\n')),validatedAndDiscarded:3,provisioningVerified:false,
    rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
   const receipt={at:120000,value};
   assert.deepEqual(saveTarget(save,side,raw,Buffer.from(raw),receipt),next);
   assert.throws(()=>saveTarget(save,side,raw,Buffer.from('not closed'),receipt));
   assert.throws(()=>saveTarget(save,side,raw,Buffer.from(raw),{...receipt,value:{...value,inverse:value.forward}}));
  }
 });
 test('slot '+side+' can only attempt a paired declaration and a single ordered inverse batch',{skip},()=>{
  const ref=routing(i),fixture=detachedLifecycleScope('link');
  const permission=grant(ref,'link-lifecycle',fixture);
  assert.deepEqual(routingTarget(permission,side,'link-lifecycle',fixture),ref);
  assert.throws(()=>routingTarget(permission,side,'routing-restore',fixture));
  assert.throws(()=>detachedLifecycleProgram(copy(i),'link'));
  for(const modules of ['lc,ltm','gtm,lc,ltm','asm,lc,ltm','apm,dos,fps,lc,ltm'])
   assert.throws(()=>detachedLifecycleProgram({...ref,modules},'link'));
  const script=detachedLifecycleProgram(ref,'link');
  const parsed=spawnSync(bash,['--noprofile','--norc','-n'],{input:script,encoding:'utf8',windowsHide:true});
  assert.equal(parsed.status,0,parsed.stderr);
  assert.equal(link107.create,new Map(remedyCases().declarations).get('link-pair'));
  assert.ok(script.includes('payload='+Buffer.from(link107.create).toString('base64')));
  assert.ok(script.includes("remove='delete gtm link /Common/qa_link'")&&script.includes("next_remove='delete gtm datacenter /Common/qa_dc'"));
  assert.ok(script.includes('inverse=("$remove" "$next_remove")'));
  assert.ok(script.includes('commit_detached() (\n  (( $# == 2 ))'));
  assert.doesNotMatch(script,/create gtm link|save sys config|modify sys provision|load sys config replace/);
 });
}

const provision='afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb'.split(' ').map(name=>
 'sys provision '+name+' {\n    level '+(routingProfile.split(',').includes(name)?'nominal':'none')+'\n}\n').join('');
const program=detachedLifecycleProgram(routing(0),'link');
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const assignments=program.slice(program.indexOf('\nboot='),program.indexOf('\n# Restricted to the two fixed priority commands'));
const fragment=program.slice(program.indexOf('link_read() (')).replaceAll('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c')
 .replaceAll('/config/bigip_gtm.conf','gtm.conf');
function run(fault,status,events){
 assert.ok(assignments.startsWith('\nboot=')&&assignments.endsWith("combined='MERGE_ONLY'"));
 assert.ok(fragment.startsWith('link_read() (')&&!fragment.includes('/config/bigip_gtm.conf'));
 const cwd=mkdtempSync(join(tmpdir(),'studio-link107-'));
 const header='#TMSH-VERSION: 17.5.1.6\n\n';
 const values={before,post,provision,fault,body:link107.create,savedBaseline:header+before,
  savedPost:header+dc.replaceAll('Common/','/Common/')+link.replaceAll('Common/','/Common/')+before,
  dc:dc.replaceAll('Common/',''),link:link.replaceAll('Common/',''),postHash:hash(post)};
 try{
  const input=[assignments,...Object.entries(values).map(([name,value])=>name+'='+quote(value)),stub,fragment].join('\n')+'\n';
  const result=spawnSync(bash,['--noprofile','--norc'],{cwd,input,encoding:'utf8',timeout:65000,
   env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'},windowsHide:true});
  assert.ifError(result.error);
  assert.equal(result.status,status,fault+' '+result.stdout+' '+result.stderr);
  assert.equal(result.stderr,'');
  assert.equal(readFileSync(join(cwd,'events'),'utf8'),events);
  assert.deepEqual(readdirSync(cwd).sort(),events.endsWith('M')?['events','gtm.conf','owned']:['events','gtm.conf']);
  if(!status)assert.equal(result.stdout,'MISSING REJECTED 01020036:3\nMISSING_DC REJECTED 01020036:3\nREADY CREATE\nREADBACK\nINVERSE_VALIDATED\nREADY DELETE\nRESTORED\n');
  else assert.doesNotMatch(result.stdout,/RESTORED/);
 }finally{rmSync(cwd,{recursive:true,force:true})}
}
test('synthetic copy verifies the merge, checks the resulting objects and inverse, then verifies exact restoration',{skip},()=>{
 run('',0,'LDVMIX');
});
test('a collision, rejected inverse control or an altered merge file holds before any commit',{skip},()=>{
 run('occupied',81,'');
 run('missing',82,'LD');
 run('tamper',86,'LDV');
});
test('postimage drift and an inconclusive inverse leave the disposable copy for supervisor recovery',{skip},()=>{
 run('post',87,'LDVM');
 run('monitor',87,'LDVM');
 run('gtm-extra',87,'LDVM');
 run('gtm-spacing',87,'LDVM');
 run('gtm-monitor',87,'LDVM');
 run('gtm-late',90,'LDVMIX');
 run('inverse',88,'LDVM');
});

const stub=String.raw`
set -uo pipefail
exec 3< <(printf 'SUBMIT CREATE\nSUBMIT DELETE\n') 4>&1
: >events
printf '%s' "$savedBaseline" >gtm.conf
mode=PTY
first="17.5.1.6 0.0.25 nominal Standalone $running ltm network"
digest(){ command sha256sum | cut -c1-64; }
sha256sum(){ [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] && printf saved; }
mktemp(){ [[ "$*" = /var/tmp/studio.XXXXXXXX ]] && command mktemp ./studio.XXXXXXXX; }
check_lock(){ return 0; }
sleep(){ return 0; }
snapshot(){
 if [[ -f owned ]];then echo "17.5.1.6 0.0.25 nominal Standalone $postHash ltm network"
 else echo "$first";fi
}
guard_snapshot(){ same "$expected"; }
timeout(){
 [[ $# = 7 && "$1 $2 $3 $4" = '-k 1 30 tmsh' ]] || return 1
 shift 4;tmsh "$@"
}
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q -c list sys provision level') printf '%s' "$provision" ;;
  '-q -c cd /Common; list gtm datacenter')
   if [[ -e owned || $fault = occupied ]];then printf '%s' "$dc";fi ;;
  '-q -c cd /Common; list gtm link')
   if [[ -e owned && $fault == monitor ]];then printf '%s' "$link" | sed 's/bigip_link/other_link/'
   elif [[ -e owned ]];then printf '%s' "$link";fi ;;
  '-q -c cd /; list recursive')
   if [[ -e owned && $fault = post ]];then printf '%s' "$post" | sed 's/lc.invalid/drift.invalid/'
   elif [[ -e owned ]];then printf '%s' "$post";else printf '%s' "$before";fi ;;
  '-q load sys config verify merge file '*)
   cmp -s "$8" <(printf '%s' "$body") || return 1
   printf V >>events
   if [[ $fault = tamper ]];then printf wrong >>"$8";fi
   echo "Validating configuration... $8" ;;
  '-q load sys config merge file '*)
   [[ ! -e owned ]] && cmp -s "$7" <(printf '%s' "$body") || return 1
   printf M >>events; : >owned
   if [[ $fault == gtm-spacing ]];then printf '%s' "$savedPost" | sed '/^$/d' >gtm.conf
   elif [[ $fault == gtm-extra ]];then printf '%s' "$savedPost" | sed 's/lc.invalid/other.invalid/' >gtm.conf
   elif [[ $fault == gtm-monitor ]];then printf '%s' "$savedPost" | sed 's/bigip_link/other_link/' >gtm.conf
   else printf '%s' "$savedPost" >gtm.conf;fi
   echo "Loading configuration... $7" ;;
  *) return 1 ;;
 esac
}
interactive_check(){
 if [[ ! -e owned && $# = 1 && "$1" = "$remove" ]];then printf L >>events
 elif [[ ! -e owned && $# = 1 && "$1" = "$next_remove" ]];then
  printf D >>events
  if [[ $fault = missing ]];then echo CLEAN;return;fi
 elif [[ -e owned && $# = 2 && "$1" = "$remove" && "$2" = "$next_remove" ]];then
  if [[ $fault = inverse ]];then echo INCONCLUSIVE;return;fi
  printf I >>events;echo CLEAN;return
 else return 1;fi
 echo 'REJECTED 01020036:3'
}
commit_detached(){
 [[ $# = 2 && "$1" = "$remove" && "$2" = "$next_remove" && -f owned ]] && guard_submission "$@" || return 1
 if [[ $fault != gtm-late ]];then printf '%s' "$savedBaseline" >gtm.conf;fi
 printf X >>events;rm -- owned;echo CLEAN
}
`;
