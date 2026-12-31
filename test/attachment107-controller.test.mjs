// Synthetic guest only. Exercise a new process for each action, including
// rollback after retention. No qualification data, transport or device.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pairedRows,pairedUndo,pairedShell,pairedState} from '../lib/paired107.mjs';
import {compileProposal,inverseLines,qualifyTransaction} from '../lib/verified-plan.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {pairedGroups107,pairedFiles107,pairedAttachmentGroup107} from '../scripts/paired-groups107.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {rule107} from '../lib/rule107-inventory.mjs';
import {attachmentPlanInventory} from '../lib/attachment107-inventory.mjs';
import {pairedAttachment107} from '../public/ve-scope107.mjs';
import {attachmentEndpoint} from '../lib/attachment107-qualification.mjs';
import {builder} from './temporal-attended.mjs';

test('the attachment requires this exact HTTP endpoint and expected body on both sides',()=>{
 const policy={before:hash('A'),after:hash('A')};
 assert.ok(attachmentEndpoint('198.18.77.3',policy));
 assert.ok(!attachmentEndpoint('198.18.77.4',policy));
 for(const wrong of [{before:hash('B'),after:hash('B')},{...policy,after:hash('B')},null])
  assert.ok(!attachmentEndpoint('198.18.77.3',wrong));
});
const win=process.platform==='win32';
const bash=win?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const hash=s=>createHash('sha256').update(s).digest('hex');
const change='modify ltm virtual /Common/qa_vip rules { /Common/qa_rule }';
const undo='modify ltm virtual /Common/qa_vip rules none';
const rows=compileProposal(change);
const make=await builder();
const marker=(profile,held)=>'STUDIO107 attach '+profile+' '+(held?'PRESENT':'ABSENT')+' COMPLETE\n';

test('only a fixed single attachment can select this adapter, with a literal removal of rules',()=>{
 assert.deepEqual(rows,[{module:'irules',task:'Rule attachment',object:'/Common/qa_vip',value:'/Common/qa_rule',
  kind:'ltm virtual',key:'ltm virtual /Common/qa_vip',command:change,extension:true,create:false,id:'attach',family:'paired107'}]);
 assert.deepEqual(pairedUndo(rows),[undo]);
 assert.deepEqual(inverseLines(rows,undo),[undo]);
 assert.ok(pairedShell(rows).includes(attachmentPlanInventory()));
 for(const bad of [undo,change+' ',change.replace('qa_rule','other'),change.replace('qa_vip','other'),change+'\n'+change]){
  assert.equal(pairedRows(bad.split('\n')),null);
  assert.throws(()=>compileProposal(bad));
 }
 for(const bad of ['delete ltm virtual /Common/qa_vip',rule107.undo,undo+'\n',undo+';quit',undo.replace('none','{}')])
  assert.throws(()=>inverseLines(rows,bad));
 for(const patch of [{merge:rule107.merge},{create:true},{value:'/Common/other'},{command:undo},{id:'rule'},{task:'iRule'}]){
  const altered=[{...rows[0],...patch}];
  assert.throws(()=>pairedUndo(altered));
  assert.throws(()=>pairedShell(altered));
  assert.throws(()=>requireExtendedQualification(altered));
 }
});

test('receipt admission and provisioning stay independent of the seven groups and fixed files',async()=>{
 const group=pairedAttachmentGroup107();
 assert.equal(group.enabled,pairedAttachment107);
 assert.equal(group.status,pairedAttachment107?'VERIFIED':'DISABLED');
 assert.equal(group.rowCount,Number(pairedAttachment107));
 assert.deepEqual(group.profiles,[['asm','ltm'],['apm','ltm']]);
 assert.equal(pairedGroups107().rowCount,9);
 assert.ok(!pairedFiles107().enabled.includes('attach'));
 for(const profile of ['asm,ltm','apm,ltm']){
  const base=marker(profile,false),post=marker(profile,true);
  assert.equal(pairedState(rows,base,false),true);
  assert.doesNotThrow(()=>readback(rows,post,undo));
  assert.throws(()=>readback(rows,base,undo));
  assert.throws(()=>readback(rows,post));
  if(pairedAttachment107){
   assert.equal(requireExtendedQualification(rows),true);
   const result=await qualifyTransaction(base,change);
   assert.equal(result.undo,undo);
   assert.equal(result.risks[0].code,'FIXED_ATTACHMENT');
  }else{
   assert.throws(()=>requireExtendedQualification(rows),/EXTENDED_UNQUALIFIED/);
   await assert.rejects(qualifyTransaction(base,change));
  }
 }
 for(const other of ['ltm','ltm,asm','apm,asm,ltm','fps,ltm','cgnat,ltm','asm,ltm,afm'])
  for(const held of [true,false])assert.throws(()=>pairedState(rows,marker(other,held),held));
});

const stamp='2026-12-01:11:00:00';
const rule=rule107.merge.replace('/Common/','Common/');
const pool='ltm pool Common/qa_origin {\n    monitor Common/http\n}\n';
const before=['ltm virtual Common/qa_vip {','    creation-time '+stamp,'    destination Common/198.18.77.3:http',
 '    ip-protocol tcp','    last-modified-time '+stamp,'    pool Common/qa_origin','    profiles {',
 '        Common/http { }','        Common/tcp { }','    }','    serverssl-use-sni disabled','    source 198.18.77.0/29',
 '    source-address-translation {','        type automap','    }','    vlans {','        Common/qa_client','    }',
 '    vlans-enabled','    vs-index 7','}',''].join('\n');
const advance=(vip,seconds)=>vip.replace('last-modified-time '+stamp,'last-modified-time 2026-12-01:11:00:'+seconds);
const post=advance(before,'10').replace('    source ', '    rules {\n        Common/qa_rule\n    }\n    source ');
const restored=advance(before,'22');
const sibling='ltm virtual Common/other {\n    last-modified-time '+stamp+'\n}\n';
const root=vip=>pool+rule+vip+sibling;
const ltm=vip=>pool+vip+sibling;
const snapshot=vip=>'17.5.1.6 0.0.25 nominal Standalone '+hash(root(vip))+' '+hash(hash(ltm(vip))+' '+hash('saved')+' none')+' '+hash('network');
const basePlan=profile=>({format:2,change,undo,original:snapshot(before),changed:snapshot(post),
 untouched:hash(hash(root(before))+' '+profile),attachmentStamp:stamp});
const local=listing=>listing.replaceAll('Common/','');
const quote=value=>"'"+value.replaceAll("'","'\\''")+"'";

test('the independent controller requires a typed original timestamp for every write and its inverse',()=>{
 const plan=basePlan('asm,ltm');
 for(const action of ['review','deploy','rollback']){
  for(const attachmentStamp of [undefined,'','2026-01-01','none\n','none;quit',{},null])
   assert.throws(()=>make(action,{...plan,attachmentStamp},rows),/ATTACHMENT_ANCHOR/);
  assert.throws(()=>make(action,{...plan,format:1},rows));
  const program=make(action,plan,rows);
  assert.ok(program.includes("attach_stamp='"+stamp+"'"));
  assert.ok(program.includes('attach_submit_guard "$@" && send_line'));
  assert.ok(!program.includes('coproc LAB { /bin/script'));
  assert.ok(program.includes('POST_INVERSE')&&program.includes('check_scoped_phase changed'));
  assert.ok(program.includes("all=$(tmsh -q -c 'cd /; list recursive' 2>/dev/null | digest)"));
 }
});

function run(cwd,profile,action,commands,status,events,output,state,fault=''){
 const plan=basePlan(profile);
 const code=make(action,action==='inspect'?{change}:plan,rows);
 const [transport,body,...extra]=code.split('\nformat=2\n');
 assert.ok(transport&&body.startsWith('interface_refs=')&&!extra.length);
 const fields={fault,commands,change,undo,profile,rule:local(rule),first:action==='rollback'?plan.changed:plan.original,
  levels:profile.split(',').map(id=>'sys provision '+id+' {\n    level nominal\n}\n').join('')};
 for(const [i,vip] of [before,post,restored].entries()){
  Object.assign(fields,{['root'+i]:root(vip),['ltm'+i]:ltm(vip),['vip'+i]:local(vip),['snap'+i]:snapshot(vip)});
 }
 const input=[...Object.entries(fields).map(([key,value])=>key+'='+quote(value)),stub,
  body.replace('/usr/bin/python -E -S -B -c',(win?'python':'python3')+' -E -S -B -c')+' <<< "$commands"',''].join('\n');
 const r=spawnSync(bash,['--noprofile','--norc'],{input,cwd,encoding:'utf8',windowsHide:true,timeout:60000,
  env:{...process.env,MSYS2_ARG_CONV_EXCL:'*'}});
 assert.ifError(r.error);
 const context=[profile,action,fault,r.status,r.stdout,r.stderr].join(' ');
 assert.equal(r.status,status,context);
 assert.equal(r.stdout,output.map(s=>s+'\n').join(''),context);
 assert.equal(r.stderr,'',context);
 assert.equal(readFileSync(join(cwd,'events'),'utf8'),events.map(s=>s+'\n').join(''),context);
 assert.equal(readFileSync(join(cwd,'state'),'utf8'),String(state));
 assert.deepEqual(readdirSync(cwd).sort(),['events','state']);
}
function scenario(name,profile,steps){
 test(name,{skip},()=>{
  const cwd=mkdtempSync(join(tmpdir(),'studio-attach107-'));
  const line=held=>Buffer.from(marker(profile,held)).toString('base64');
  const start=held=>['INFO fixture '+basePlan(profile).untouched+' '+stamp,line(held)];
  try{steps((...args)=>run(cwd,profile,...args),start,['APPLIED '+snapshot(post),line(true)])}
  finally{rmSync(cwd,{recursive:true,force:true})}
 });
}
const checks=['forward','combined'];
const writes=[...checks,'apply','inverse'];
for(const profile of ['asm,ltm','apm,ltm']){
 scenario(profile+' inspect, review, retain and fresh rollback preserve all sibling and saved bytes',profile,(step,start,applied)=>{
  step('inspect','',0,[],[...start(false),'CLOSED'],0);
  step('review','CLOSE',0,checks,[...start(false),'READY','CLOSED'],0);
  step('deploy','APPLY\nRETAIN',0,writes,[...start(false),'READY',...applied,'REVERSIBLE','RETAINED'],1);
  for(const fault of ['saved','sibling','scope','wrong-rule','network','wrong-profile'])
   step('rollback','RESTORE',82,[],[],1,fault);
  step('rollback','RESTORE\nCONFIRM',0,['inverse','inverse','detach'],[...start(true),'READY','DETACHED','RESTORED'],2);
 });
}
scenario('detached service needs a fresh controller confirmation','asm,ltm',(step,start,applied)=>{
 step('deploy','APPLY\nRETAIN',0,writes,[...start(false),'READY',...applied,'REVERSIBLE','RETAINED'],1);
 step('rollback','RESTORE\nSKIP',95,['inverse','inverse','detach'],[...start(true),'READY','DETACHED'],2);
});
scenario('a post-commit inverse failure never retains the attachment','asm,ltm',(step,start,applied)=>{
 step('deploy','APPLY\nRETAIN',92,[...writes,'inverse','detach'],[...start(false),'READY',...applied,'POST_INVERSE'],2,'first-inverse');
});
scenario('failed combined validation prevents the forward write','apm,ltm',(step,start)=>{
 step('deploy','APPLY\nRETAIN',85,checks,[...start(false),'INVERSE'],0,'combined');
});

const stub=`
set -uo pipefail
mode=PTY
format=2
boot=fixture
[[ -e state ]] || printf 0 >state
: >events
digest(){ command sha256sum | cut -c1-64; }
sha256sum(){
 [[ "$*" == '/config/bigip.conf /config/bigip_base.conf' ]] || return 1
 if [[ $fault == saved ]];then printf drift;else printf saved;fi
}
snapshot(){ local key=snap$(<state);printf '%s' "\${!key}"; }
guard_submission(){ same "$expected"; }
wait_monitors(){ return 0; }
timeout(){
 [[ $# == 7 && "$1 $2 $3 $4" == '-k 1 30 tmsh' ]] || return 1
 shift 4;tmsh "$@"
}
interactive_check(){
 if [[ $(<state) == 0 && $# == 1 && "$1" == "$change" ]];then echo forward >>events
 elif [[ $(<state) == 0 && $# == 2 && "$1" == "$change" && "$2" == "$undo" ]];then
  echo combined >>events
  [[ $fault != combined ]] || return 1
 elif [[ $(<state) == 1 && $# == 1 && "$1" == "$undo" ]];then
  echo inverse >>events
  if [[ $fault == first-inverse && $(grep -c '^inverse$' events) == 1 ]];then return 1;fi
 else return 1;fi
 echo CLEAN
}
commit_plan(){
 attach_submit_guard "$@" || return 1
 if [[ $(<state) == 0 && "$1" == "$change" ]];then
  echo apply >>events; printf 1 >state
 elif [[ $(<state) == 1 && "$1" == "$undo" ]];then
  echo detach >>events; printf 2 >state
 else return 1;fi
 echo CLEAN
}
tmsh(){
 local name
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device Common/device { }' ;;
  '-q list sys provision level')
   if [[ $fault == wrong-profile ]];then printf 'sys provision ltm {\n    level nominal\n}\n'
   else printf '%s' "$levels";fi ;;
  '-q -c cd /Common; list ltm rule qa_rule')
   if [[ $fault == wrong-rule ]];then printf '%s' "$rule" | sed 's/return/reject/'
   else printf '%s' "$rule";fi ;;
  '-q -c cd /Common; list ltm virtual qa_vip')
   name=vip$(<state);printf '%s' "\${!name}" ;;
  '-q -c cd /; list recursive')
   name=root$(<state)
   if [[ $fault == sibling ]];then printf '%s' "\${!name}" | sed '/Common\\/other/,$s/11:00:00/11:00:15/'
   else printf '%s' "\${!name}";fi ;;
  '-q -c cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive')
   name=ltm$(<state)
   if [[ $fault == scope ]];then printf '%s' "\${!name}" | sed 's/monitor Common\\/http/monitor Common\\/tcp/'
   else printf '%s' "\${!name}";fi ;;
  '-q -c cd /; list net vlan recursive; list net route-domain recursive; list net self recursive')
   if [[ $fault == network ]];then printf changed;else printf network;fi ;;
  *) return 1 ;;
 esac
}
`;
