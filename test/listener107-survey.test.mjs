// Synthetic journal and PTY checks only. No live sockets or device access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import {hash} from '../lib/live-verify.mjs';
import {routingTarget,routingScope} from './module106-grant.mjs';
import {routingProfile,linkInventory} from './link107-inventory.mjs';
import {listenerProgram,listenerVectors,listenerFixture} from './listener107-survey.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';
import {dnsStages,dnsUndo} from './rc29-dns-lab.mjs';

const step='listener-survey';
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('192.0.2.'+(i+1)),boot:hash('boot'+i),saved:hash('saved'+i),running:hash('run'+i),
 config:hash('cfg'+i),point:hash('point'+i)}));
const trial=i=>({...references[i],disposableCopy:true,modules:routingProfile,
 boot:hash('copy'+i),config:hash('disk'+i),point:hash('snapshot'+i),running:hash('live'+i)});
const vectors=listenerVectors(),script=listenerProgram(trial(0));
const messages=vectors.flatMap(({id})=>[id+'-create',id+'-paired']);

test('both GTM copies require the dedicated fixture, projection, original references and immutable target',()=>{
 assert.equal(listenerFixture(),'89d083911124d89ad63e76fcca3dabea609e2569b1e6586536301abf91244a19');
 for(const [i,original] of references.entries()){
  const ref=trial(i),side=String(i+1);
  const grant={scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,
   moduleTrial:ref,wizardFixture:routingScope(side,step,ref,listenerFixture())};
  assert.deepEqual(routingTarget(grant,side,step,listenerFixture()),ref);
  assert.throws(()=>routingTarget(grant,side,'link-lifecycle',listenerFixture()));
  assert.throws(()=>routingTarget(grant,side,'module-survey',listenerFixture()));
  assert.throws(()=>routingTarget(grant,side,step,hash('different')));
  for(const patch of [{disposableCopy:false},{modules:original.modules},{boot:original.boot},{target:references[1-i].target},
   {point:original.point},{config:original.config},{modules:'gtm,lc,ltm'},{modules:'afm,asm,avr,gtm,ltm'}])
   assert.throws(()=>routingTarget({...grant,moduleTrial:{...ref,...patch}},side,step,listenerFixture()));
  assert.throws(()=>listenerProgram(original));
  assert.throws(()=>listenerProgram({...ref,modules:'afm,asm,avr,gtm,ltm'}));
  assert.throws(()=>listenerProgram({...ref,modules:'asm,ltm'}));
  assert.throws(()=>listenerProgram(ref,'command'));
 }
});

test('exact UDP form, missing dependency, collision and separate UDP/TCP controls preserve dependency order',()=>{
 const cases=Object.fromEntries(vectors.map(row=>[row.id,row]));
 const op=extendedOperation('gtm','DNS listener'),command=op.compile(op);
 assert.equal(vectors.length,11);
 assert.deepEqual(cases['missing-vlan'].commands,[command]);
 assert.deepEqual(cases.wizard.commands,['create net vlan /Common/studio_client tag 71',command]);
 assert.deepEqual(cases.wizard.undo,['delete gtm listener /Common/studio_dns_udp','delete net vlan /Common/studio_client']);
 assert.deepEqual(cases.duplicate.commands,[...cases.wizard.commands,command]);
 assert.deepEqual(cases['lab-both'].commands.slice(2),dnsStages);
 assert.deepEqual(cases['lab-both'].undo,[...dnsUndo,'delete net self /Common/qa_front','delete net vlan /Common/qa_client']);
 assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|\bcommit\w*|\b(save|load) sys config|modify sys provision/);
 assert.match(script,/submit cli transaction validate-only/);
 assert.match(script,/delete cli transaction/);
 assert.match(script,/failure="\$failure@\$ordinal"/);
 assert.equal(script.match(/^probe /gm).length,22);
 assert.throws(()=>listenerVectors([]));
});

const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
test('generated validation program parses and checks profiles, namespace, grant order and saved state guards',
 {skip:!existsSync(bash)&&'Requires Bash'},()=>{
 const run=(body,args=[])=>spawnSync(bash,['--noprofile','--norc',...args],{input:body,encoding:'utf8',timeout:15000,windowsHide:true});
 assert.equal(run(script,['-n']).status,0);
 const section=script.slice(script.indexOf('\nlistener_inputs(){'));
 const stub=String.raw`
set -o pipefail
tmsh(){
 case "$3" in
  'cd /Common; list ltm profile '*)
    read -r _ _ _ _ _ p name <<< "$3"
    [[ "$p" = "$name" && "$p" != "$fault" ]] || return 1
    echo "ltm profile $p $p { }";;
  'cd /; list recursive') echo "sys provision ltm { }"
    if [[ $fault = collision ]];then echo 'gtm listener Common/qa_dns_udp {';fi
    if [[ $fault = fallback ]];then echo 'description 198.18.77.3';fi ;;
  *'gtm listener recursive'|*'gtm pool a recursive'|*'gtm wideip a recursive') return 1 ;;
  'cd /Common; list gtm pool a'|'cd /Common; list gtm wideip a') return 0 ;;
  'cd /Common; list gtm listener') if [[ $fault = existing ]];then echo 'listener';fi ;;
  *' recursive') return 0 ;;
  *) return 1 ;;
 esac
}
empty_objects(){ [[ $fault != residue ]]; }
unchanged(){ [[ $fault != drift ]]; }
interactive_check(){ if [[ $fault = mixed ]];then echo 'CLEAN REJECTED';else echo CLEAN;fi; }
`;
 for(const fault of ['none','dns','udp','tcp','collision','fallback','residue','existing','drift','order','mixed']){
  const permits=messages.map(id=>'CHECK '+id);
  if(fault==='order')permits.reverse();
  const r=run('fault='+fault+'\nexec 3<<END\n'+permits.join('\n')+'\nEND\n'+stub+section);
  assert.ifError(r.error);
  if(fault==='none'){
   assert.equal(r.status,0,r.stderr);
   assert.deepEqual(r.stdout.trim().split('\n'),[...messages.map(id=>id+'|CLEAN'),'UNCHANGED']);
  }else{
   assert.notEqual(r.status,0,fault);
   assert.equal(r.stdout,'');
  }
 }
});

test('mock PTY discards partial batches and reports the 1-based stage without forwarding the parser text',
 {skip:!existsSync(bash)&&'Requires Bash'},()=>{
 const probe=script.slice(script.indexOf('interactive_check()'),script.indexOf('# This diagnostic'))
  .replace(/coproc LAB \{ [^\n]+/,'coproc LAB { mock_pty; }');
 assert.doesNotMatch(probe,/\/bin\/script|tmsh -q|submit cli transaction(?! validate-only)/);
 const mock=String.raw`
sleep(){ :; }
mock_pty(){
 local p='tester@(ve)(cfg-sync Standalone)(Active)(/Common)(tmos)' count=0 queued=0 msg cmd reply
 printf '%s# ' "$p"
 while IFS= read -r cmd; do
  printf '%s\r\n' "$cmd"
  msg=''
  case "$cmd" in
   'create cli transaction') ;;
   'create net vlan '*|'create gtm listener '*)
    (( ++count ))
    if (( count == fault ));then msg='Syntax Error: unexpected private text'
    else msg=$'Command added to the current transaction\r\n';queued=1;fi ;;
   'submit cli transaction validate-only')
    (( count==2 && fault>2 )) || return 1
    if (( fault==3 ));then msg='01020036:3: missing test object';fi ;;
   'delete cli transaction')
    if (( queued ));then
     printf 'Batch mode transaction is not empty, it will be lost, delete it? (y/n) '
     IFS= read -r -N 1 reply && [[ "$reply" = y ]] || return 1
     printf 'y\r\n'
    fi
    printf '%s# ' "$p";continue ;;
   quit) return 0 ;;
   *) return 1 ;;
  esac
  printf '%s[batch mode]%s# ' "$msg" "$p"
 done
 return 1
}
`;
 const args=vectors.find(r=>r.id==='wizard').commands.map(cmd=>"'"+cmd+"'").join(' ');
 const body=mock+probe+'\nfor fault in 1 2 3 4;do interactive_check '+args+' || exit 1;done\n';
 const run=spawnSync(bash,['--noprofile','--norc'],{input:body,encoding:'utf8',timeout:20000,windowsHide:true});
 assert.equal(run.status,0,run.stderr);
 assert.deepEqual(run.stdout.trim().split(/\r?\n/),['STAGE_SYNTAX_UNEXPECTED@1','STAGE_SYNTAX_UNEXPECTED@2','REJECTED 01020036:3','CLEAN']);
});

let state;
function openGuest(){
 state.opened++;
 const child=new EventEmitter();
 child.stdout=new PassThrough();
 child.stdin=new Writable({write(chunk,_,done){
  const id=chunk.toString().trim().slice(6);
  state.writes.push(id);
  const result=id==='missing-vlan-create'?'REJECTED 01020036:3':id==='wizard-paired'?'STAGE_SYNTAX_UNEXPECTED@3':'CLEAN';
  child.stdout.write((state.reply??id+'|'+result)+'\n');
  done();
 },final(done){
  child.stdout.end(state.trailer??'UNCHANGED\n');
  setImmediate(()=>child.emit('close',state.code??0));
  done();
 }});
 child.stdout.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+[trial(0).running,hash('ltm'),hash('net')].join(' ')+'\n');
 return child;
}
const subject=new URL('listener107-survey.mjs?mock',import.meta.url).href;
globalThis.listenerMocks={openGuest};
const mocks={
 '../lib/plan-runtime.mjs':'export const {openGuest}=globalThis.listenerMocks',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=()=>({uid:9,mode:384,dev:1,ino:2,isSocket:()=>true}),realpathSync=x=>x'
};
const hooks=registerHooks({
 resolve(name,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(mocks,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mocks[name])};
  return next(name,ctx);
 },
 load(url,ctx,next){
  const result=next(url,ctx);
  return url===subject?{...result,source:'const process={getuid:()=>9};\n'+result.source}:result;
 }
});
const {listenerSurvey}=await import('./listener107-survey.mjs?mock').finally(()=>{hooks.deregister();delete globalThis.listenerMocks});
const guest=['-T','-F','/dev/null','-S','/fixture/controller','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.1'];
function run(patch={},args=guest){
 state={opened:0,writes:[],guards:[],...patch};
 return listenerSurvey(args,async id=>{state.guards.push(id);return id!==state.denied},trial(0));
}
test('each discarded transaction requires a current confirmation. Staging remains distinct from an MCPD rejection',async()=>{
 const report=await run();
 assert.deepEqual(state.writes,messages);
 assert.deepEqual(state.guards,['begin',...messages,'complete']);
 assert.equal(report.status,'DISCARDED');
 assert.equal(report.checks[2].forward,'REJECTED 01020036:3');
 assert.equal(report.checks[3].combined,'STAGE_SYNTAX_UNEXPECTED@3');
 for(const key of ['deploymentEnabled','productionApproved','trafficVerified','rollbackVerified'])
  assert.equal(report[key],false);
 assert.doesNotMatch(JSON.stringify(report),/192\.0\.2\.1|qa_client|controller/);
});
test('wrong transport, failed reservation, impossible stage, raw output or missing closure yield no receipt',async()=>{
 for(const args of [guest.with(8,'root@192.0.2.2'),guest.with(6,'-oProxyCommand=other'),[...guest,'text']]){
  await assert.rejects(run({},args));
  assert.equal(state.opened,0);
 }
 for(const change of [{denied:'begin'},{denied:'lab-udp-paired'},{denied:'complete'},{code:1},
  {trailer:''},{trailer:'UNCHANGED\nextra\n'},{reply:'unexpected|CLEAN'},{reply:'minimal-create|STAGE_OTHER@2'},
  {reply:'minimal-create|CLEAN|extra'},{reply:'minimal-create|internal object text'}])
  await assert.rejects(run(change),/LISTENER_SURVEY_UNCONFIRMED/);
});

// The GTM namespace has an independent file. Protect it during every
// discarded pair even when the enrolled common/base hashes do not move.
test('profile and GTM, common and base file changes hold the survey',
 {skip:!existsSync(bash)&&'Requires Bash'},()=>{
 const inventory=linkInventory();
 assert.ok(script.includes(inventory));
 const levels=inventory.slice(inventory.indexOf('levels(){'),inventory.indexOf('empty_objects(){'));
 const unchanged=script.slice(script.indexOf('unchanged(){'),script.indexOf('[[ "$mode" = PTY'));
 const stub=String.raw`
set -o pipefail
link_checkpoint=original
saved=unchanged
link_read(){ [[ "$1" = levels && "$2" = empty && $fault != profile ]]; }
link_saved(){ if [[ $fault = gtm ]];then printf changed;else printf original;fi; }
guard_submission(){ [[ $fault != guard ]]; }
sha256sum(){
 [[ "$1" = /config/bigip.conf && "$2" = /config/bigip_base.conf ]] || return 1
 if [[ $fault = file ]];then printf changed;else printf unchanged;fi
}
digest(){ cat; }
`;
 const body=stub+levels+unchanged+'\nunchanged || exit 1\nfor fault in profile gtm guard file;do if unchanged;then exit 2;fi;done\n';
 const run=spawnSync(bash,['--noprofile','--norc'],{input:body,encoding:'utf8',timeout:15000,windowsHide:true});
 assert.ifError(run.error);
 assert.equal(run.status,0,run.stderr);
});

test('the exact 15-module projection rejects missing, duplicate or extra levels',()=>{
 const python=process.platform==='win32'?'python':'python3';
 const projector=linkInventory().split("/usr/bin/python -E -S -B -c '")[1].split("'")[0];
 const listing='afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb'.split(' ').map(module=>
  'sys provision '+module+' { level '+(['gtm','ltm'].includes(module)?'nominal':'none')+' }\n').join('');
 const parse=input=>spawnSync(python,['-E','-S','-B','-c',projector,'levels','empty',trial(1).running],
  {input,encoding:'utf8',timeout:15000,windowsHide:true});
 const valid=parse(listing);
 if(valid.error?.code==='ENOENT')return assert.fail('Requires Python 3');
 assert.equal(valid.status,0,valid.stderr);
 for(const invalid of [listing.replace('lc { level none','lc { level nominal'),listing.replace('afm { level none','afm { level nominal'),
  listing.replace(/^.*\n/,''),listing+'sys provision swg { level none }\n',listing+'sys provision test { level none }\n'])
  assert.equal(parse(invalid).status,1);
});

test('the 44 recorded GTM controls bind each negative case and withhold rollback',async()=>{
 const {default:record}=await import('../evidence/listener-107-controls.json',{with:{type:'json'}});
 assert.equal(record.version,'1.07');
 assert.deepEqual(record.trials.map(t=>t.slot),[1,2]);
 assert.notEqual(record.trials[0].grant,record.trials[1].grant);
 let end=0;
 const rejected={'missing-vlan':'01070335:3','missing-dns-profile':'01020036:3',duplicate:'01020066:3'};
 for(const row of record.trials){
  assert.equal(row.guards.length,messages.length+2);
  for(const n of [row.started,...row.guards,row.finished]){
   assert.ok(Number.isSafeInteger(n)&&n>end);end=n;
  }
  for(const key of ['managementRestored','baselineMatched','grantClosed'])assert.equal(row[key],true);
  assert.deepEqual(row.result,{version:'17.5.1.6',build:'0.0.25',modules:'gtm,ltm',scope:listenerFixture(),
   result:'OBSERVED',status:'DISCARDED',disposableCopy:true,validationOnly:true,cleanup:true,rollbackVerified:false,
   trafficVerified:false,productionApproved:false,deploymentEnabled:false,
   checks:vectors.map(({id})=>({id,forward:rejected[id]?'REJECTED '+rejected[id]:'CLEAN',
    combined:['lab-network','lab-fallback'].includes(id)?'CLEAN':'SUBMIT_FAILURE'}))});
 }
});
