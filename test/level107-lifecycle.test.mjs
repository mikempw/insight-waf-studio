// No appliance, controller or network requests. Exercise the guest shell with
// a synthetic running state and a disposable module provisioning fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {levelFixture107,levelProgram107,levelGuards} from './level107-lifecycle.mjs';
import {levelScope107,levelTarget107} from './module106-grant.mjs';

const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const step='level-lifecycle';
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('192.0.2.'+(i+1)),boot:hash('boot'+i),saved:hash('saved'+i),running:hash('run'+i),
 config:hash('cfg'+i),point:hash('point'+i)}));
const trial=i=>({...references[i],disposableCopy:true,
 boot:hash('copy'+i),config:hash('disk'+i),point:hash('snapshot'+i)});
const script=levelProgram107(trial(0));
const fixture=levelFixture107();

const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const change='modify sys provision asm level minimum';
const restore='modify sys provision asm level nominal';
test('one original-profile disposable slot, one existing module and no save, restart or other writes',()=>{
 const ref=trial(0);
 const bind=r=>levelScope107('1',step,r,fixture);
 const grant={scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,moduleTrial:ref,wizardFixture:bind(ref)};
 assert.equal(levelTarget107(grant,'1',step,fixture),ref);
 for(const [side,other] of [['2',step],['1','module-provision'],['1','asm-restore'],['1','report-survey']])
  assert.throws(()=>levelTarget107(grant,side,other,fixture));
 for(const patch of [{saved:hash('drift')},{running:hash('other')},{target:references[1].target},{boot:references[0].boot},
  {config:references[0].config},{point:references[0].point},{command:'bad'},{modules:'gtm,ltm'},{disposableCopy:false}]){
  const moduleTrial={...ref,...patch};
  assert.throws(()=>levelTarget107({...grant,moduleTrial,wizardFixture:bind(moduleTrial)},'1',step,fixture));
 }
 for(const patch of [{deploymentEnabled:true},{disposableCopies:true},{moduleWorker:{}},{platformTrial:{}},{wizardFixture:hash('old')}])
  assert.throws(()=>levelTarget107({...grant,...patch},'1',step,fixture));
 assert.throws(()=>levelProgram107(trial(1)));
 assert.throws(()=>levelProgram107(references[0]));
 assert.throws(()=>levelProgram107(ref,'other'));
 assert.equal(levelGuards.length,4);
 assert.ok(script.includes('commit_level() (\n  (( $# == 1 ))'));
 assert.match(script,/module=="asm"/);
 assert.ok(script.includes('guard_submission "$@" && send_line'));
 assert.ok(script.includes("change='"+change+"'")&&script.includes("restore='"+restore+"'"));
 assert.doesNotMatch(script,/save sys config|load sys config|reboot|commit_priority|commit_copy/i);
 assert.equal((script.match(/modify sys provision/g)??[]).length,2);
 assert.equal((script.match(/send_line 'submit cli transaction'/g)??[]).length,1);
});
const asm='sys provision asm {\n    level nominal\n}\n';
const root='sys global-settings { }\n'+asm+'sys provision ltm {\n    level nominal\n}\n';
const startup=['#TMSH-VERSION: 17.5.1.6\n','#TMSH-VERSION: 17.5.1.6\n\n'+asm];
const lower=s=>s.replace('level nominal','level minimum');
const pair=data=>hash(data.map((line,i)=>hash(line)+'  /config/bigip'+(i?'_base':'')+'.conf\n').join(''));
const prog=read('level107-inventory.py').replace(/def startup\(path\):[\s\S]*?def pair/,`import json
fixture=json.loads(os.environ["LEVEL_FIXTURE"])
def startup(path):
 return fixture[1 if path.endswith("_base.conf") else 0].encode("ascii")
def pair`);
assert.ok(!prog.includes('os.open'));
function project(mode,actual,files,start=root,original=startup,observed=actual,stored=files){
 const result=spawnSync(process.platform==='win32'?'python':'python3',['-E','-S','-B','-c',prog,
  mode,hash(start),hash(observed),pair(stored),pair(original)],
  {input:actual,encoding:'utf8',windowsHide:true,timeout:7500,env:{...process.env,LEVEL_FIXTURE:JSON.stringify(files)}});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 return result.status;
}
test('saved drift is never rounded away and only a literal existing nominal stanza may change',()=>{
 assert.equal(project('nominal',root,startup),0);
 assert.equal(project('minimum',lower(root),startup),0);
 assert.equal(project('minimum',lower(root),startup.map(lower)),0);
 for(const bad of [root.replace(asm,''),root.replace(asm,'sys provision asm { }\n'),root+asm,
  root.replace('level nominal','level nominal\n    cpu-ratio 1'),root.replace('asm','apm')])
  assert.notEqual(project('nominal',bad,startup,bad),0);
 for(const bad of [root,lower(root)+'\n',lower(root).replace('ltm','afm'),lower(root)+asm,lower(root).replace('minimum','none')])
  assert.notEqual(project('minimum',bad,startup),0);
 for(const files of [[startup[0]+'\n',startup[1]],startup.map(lower),startup.map(x=>x.replace(asm,'')),
  [startup[0],startup[1]+asm],startup.toReversed()])assert.notEqual(project('nominal',root,files),0);
 assert.notEqual(project('minimum',lower(root),[startup[0]+'\n',lower(startup[1])]),0);
 assert.notEqual(project('minimum',lower(root),startup,root,startup,root),0);
 assert.notEqual(project('minimum',lower(root),startup,root,startup,lower(root),startup.map(lower)),0);
});

test('an Active prompt cannot erase a second protected-field edit during an ASM change',()=>{
 const before=root+'sys file ssl-key /Common/test.key {\n    passphrase synthetic-a\n}\n';
 const minimum=lower(before);
 assert.equal(project('minimum',minimum,startup,before),0);
 assert.notEqual(project('minimum',minimum.replace('synthetic-a','synthetic-b'),startup,before),0);
 assert.notEqual(project('nominal',before.replace('synthetic-a','synthetic-b'),startup,before),0);
});

const stub=String.raw`
set -uo pipefail
exec 3<&0 4>&1 </dev/null
echo nominal > stage
printf '' > steps
mode=PTY
levels='asm nominal
ltm nominal'
running=__RUNNING__
saved=__SAVED__
change=change
restore=restore
snapshot(){
 local id
 case "$(<stage)" in
  nominal) id=$running ;;
  minimum) id=__CHANGED__ ;;
  *) return 1 ;;
 esac
 echo "17.5.1.6 0.0.25 nominal Standalone $id __LTM__ __NET__"
}
first=$(snapshot)
expected=$first
SECONDS=0
bigstart(){
 local status=run
 if [[ "$fault" = recycling && "$SECONDS" -gt 30 && "$SECONDS" -lt 45 || "$fault" = stopped ]];then status=down;fi
 printf 'asm %s\nmcpd run\ntmm run\nsod run\n' "$status"
}
sleep(){ if [[ "$1" = 10 && "$fault" != transient && "$fault" != recycling && "$fault" != delayed ]];then SECONDS=$((SECONDS+300));else SECONDS=$((SECONDS+$1));fi; }
check_lock(){ [[ "$fault" != boot || "$(<stage)" != minimum ]]; }
baseline(){
 local phase
 phase=$(<stage)
 if [[ "$phase" = minimum ]];then
  [[ "$fault" != unavailable && "$levels" = "$minimum_map" && "$saved" = __ACTIVE__ &&
   ( "$fault" != transient || "$SECONDS" -gt 40 ) ]]
 else
  [[ "$fault" != wrong && "$levels" = "$nominal_map" && "$saved" = __SAVED__ &&
   ( "$fault" != returned || ! -s steps ) ]]
 fi
}
level_inventory(){
 [[ "$1" = "$(<stage)" && ( "$1" != minimum || "$fault" != drift ) && "$5" = __SAVED__ &&
  ( "$1" != nominal || ! -s steps || "$fault" != stale ) ]]
}
interactive_check(){
 if [[ $# = 0 && "$fault" = delayed && "$SECONDS" -lt 45 ]];then echo INITIAL_PROMPT;return 1;fi
 if [[ $# = 0 && "$fault" = lost ]];then echo RESULT;return 1;fi
 if [[ $# = 0 && "$(<stage)" = minimum && "$fault" = reboot ]];then echo INITIAL_PROMPT;return 1;fi
 if [[ "$fault" = inverse && "$*" = restore && "$(<stage)" = minimum ]];then echo STAGE;return 1;fi
 if [[ "$fault" = validation && "$*" = "change restore" ]];then echo SUBMIT;return 1;fi
 echo CLEAN
}
commit_level(){
 [[ $# = 1 ]] && guard_submission "$@" || return 1
 case "$(<stage)-$1" in
  nominal-change) echo minimum > stage ;;
  minimum-restore) echo nominal > stage ;;
  *) return 1 ;;
 esac
 echo "$phase" >> steps
 [[ "$fault" != uncertain || "$phase" != MINIMUM ]] || return 1
 echo CLEAN
}
`.replace(/__(\w+)__/g,(_,name)=>hash(name));
const testBody=read('level107-lifecycle.sh')
 .replace(/saved_pair\(\)\{[\s\S]*?\ngtm=\$\(other_saved\)/,`saved_pair(){ echo __ACTIVE__; }
other_saved(){
 if [[ "$fault" = gtm && "$(<stage)" = minimum ]];then echo DIFFERENT;else echo ABSENT;fi
}
gtm=$(other_saved)`.replace('__ACTIVE__',hash('ACTIVE')));
function shellCase(fault,status,count){
 const dir=mkdtempSync(join(tmpdir(),'test-level-lifecycle-'));
 try{
  const phases=['MINIMUM','NOMINAL'];
  const input='SUBMIT MINIMUM\nSUBMIT '+(fault==='permit'?'other':'NOMINAL')+'\n';
  const r=spawnSync(bash,['--noprofile','--norc','-c',stub+testBody],{cwd:dir,env:{...process.env,fault},
   input,timeout:60000,encoding:'utf8',windowsHide:true});
  assert.ifError(r.error);
  assert.equal(r.status,status,fault+': '+r.stderr+' '+r.stdout);
  assert.equal(readFileSync(join(dir,'steps'),'utf8'),phases.slice(0,count).map(x=>x+'\n').join(''));
  assert.equal(r.stdout.includes('RESTORED'),status===0);
 }finally{rmSync(dir,{recursive:true,force:true});}
}
test('bounded startup and inverse waits cannot convert drift or a reboot prompt into restoration',{skip},()=>{
 const result=spawnSync(bash,['--noprofile','--norc','-n'],{input:script,encoding:'utf8',windowsHide:true});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
 assert.doesNotMatch(testBody,/tmsh|\/config\//);
 for(const item of [['normal',0,2],['transient',0,2],['recycling',0,2],['delayed',0,2],['lost',109,1],['stopped',109,1],['wrong',104,0],['validation',107,0],['uncertain',108,1],
  ['boot',109,1],['reboot',109,1],['unavailable',109,1],['drift',109,1],['gtm',109,1],
  ['inverse',110,1],['permit',111,1],['returned',112,2],['stale',112,2]])shellCase(...item);
});

// Verify the full controller framing without any SSH calls.
import {registerHooks} from 'node:module';
import {PassThrough,Writable} from 'node:stream';
import {EventEmitter} from 'node:events';
const target=new URL('level107-lifecycle.mjs?synthetic',import.meta.url).href;
let run;
const mock={
 spawn(binary,argv){
  assert.equal(binary,'/usr/bin/ssh');
  assert.match(argv.at(-1),/^exec timeout -k 5 790 \/bin\/bash -c '/);
  run.started=true;
  const child=new EventEmitter();
  const stream=child.stdout=new PassThrough();
  const emit=()=>{
   while(run.queue.length){
    const event=run.queue.shift();
    stream.write(event+'\n');
    if(event.startsWith('READY '))break;
   }
  };
  stream.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+[run.ref.running,hash('ltm'),hash('net')].join(' ')+'\n');
  emit();
  child.stdin=new Writable({write(data,_,cb){
   run.writes.push(data.toString().trim());
   if(run.queue.length)emit();
   cb();
  },final(cb){
   stream.end(run.trailing?'extra\n':'');
   setImmediate(()=>child.emit('close',run.exit??0));
   cb();
  }});
  return child;
 },
 stat(path){return {uid:9,dev:1,ino:path,mode:384,isSocket:()=>true}}
};
const mocks={
 'node:child_process':'export const {spawn}=globalThis.levelLifecycle107Mock',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=globalThis.levelLifecycle107Mock.stat,realpathSync=x=>x'
};
globalThis.levelLifecycle107Mock=mock;
const hooks=registerHooks({
 resolve(name,ctx,next){
  if(ctx.parentURL===target&&Object.hasOwn(mocks,name))return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mocks[name])};
  return next(name,ctx);
 },
 load(url,ctx,next){
  const out=next(url,ctx);
  return url===target?{...out,source:"const process={platform:'linux',getuid:()=>9};const console={error(){}};\n"+out.source}:out;
 }
});
const {levelLifecycle107}=await import('./level107-lifecycle.mjs?synthetic').finally(()=>{
 hooks.deregister();delete globalThis.levelLifecycle107Mock;
});
const guest=n=>['-T','-F','/dev/null','-S','/fixture/'+n,'-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+n];
let round=0;
function execute(options={}){
 run={writes:[],guards:[],ref:{...trial(0),point:hash('test'+(++round))},
  queue:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','MINIMUM_READY',
   'INVERSE_VALIDATED','READY NOMINAL','REQUESTED_NOMINAL','RESTORED'],...options};
 return levelLifecycle107(guest(1),async action=>{
  run.guards.push(action);
  return action!==run.deny;
 },run.ref);
}
test('an acknowledgement is never startup, and a second confirmation is mandatory for inverse dispatch',async()=>{
 const result=await execute();
 assert.deepEqual(run.guards,levelGuards);
 assert.deepEqual(run.writes,['SUBMIT MINIMUM','SUBMIT NOMINAL']);
 assert.equal(result.proposal,hash(change));
 assert.equal(result.inverse,hash(restore));
 for(const key of ['sameBoot','promptActive','runningMatched','savedMatched','rollbackVerified'])assert.equal(result[key],true);
 for(const key of ['restartVerified','trafficVerified','productionApproved','deploymentEnabled'])assert.equal(result[key],false);
 assert.doesNotMatch(JSON.stringify(result),/192\.0\.2|F5BIGIP|\/config\//);
 await assert.rejects(execute({ref:run.ref}));
 assert.ok(!run.started);
 for(const patch of [...levelGuards.map(deny=>({deny})),{trailing:true},{exit:112},
  {queue:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','READY NOMINAL']},
  {queue:['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','MINIMUM_READY','INVERSE_VALIDATED','READY NOMINAL','REQUESTED_NOMINAL','REBOOT REQUIRED']}]){
  await assert.rejects(execute(patch));
  if(patch.deny)assert.ok(!run.writes.includes('SUBMIT '+patch.deny));
 }
});
