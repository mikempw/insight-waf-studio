// Synthetic protocol only. Production guest and monitor logic run in local
// Bash with fixture listings, simulated commits and a clock that skips waits.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {existsSync,readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerHooks} from 'node:module';
import {DatabaseSync} from 'node:sqlite';
import {nativePath} from '../lib/plan-runtime.mjs';
import {hash} from '../lib/live-verify.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const read=name=>readFileSync(new URL('../lib/'+name+'.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const guest=read('plan-guest');
const pool='/Common/studio_trial_pool';
const change='modify ltm pool '+pool+' monitor /Common/tcp',undo='modify ltm pool '+pool+' monitor none';
const snapshot=letter=>'17.5.1.6 0.0.25 nominal Standalone '+[letter,'b','c'].map(x=>x.repeat(64)).join(' ');
const original=snapshot('a'),post=snapshot('d'),boot=hash('fixture boot');
const backend='ltm node Common/qa_backend_a {\n    address 198.18.78.4\n}\n';
const listing=state=>`ltm pool Common/studio_trial_pool {
    members {
        Common/qa_backend_a:pcsync-https {
            address 198.18.78.4
${state?'            session monitor-enabled\n            state '+state+'\n':''}        }
    }
    monitor ${state?'Common/tcp':'none'}
}
`;
const fixture=[read('plan-times'),read('plan-domain'),read('plan-monitor'),`
set -o pipefail
mode=PTY
tick=0
snapshot(){
 if [[ -e drift ]];then echo "$drifted";elif [[ -e committed ]];then echo "$post";else echo "$first";fi
}
guard_submission(){ same "$expected"; }
digest(){ sha256sum | cut -c1-64; }
interactive_check(){
 [[ "$*" = "$apply" || "$*" = "$apply $inverse" || "$*" = "$inverse" ]] || return 1
 if [[ -e committed && "$*" = "$inverse" ]];then
   case "$fault" in
     POST_INVERSE) return 1;;
     POST_DRIFT) echo changed >drift;;
   esac
 fi
 echo CLEAN
}
commit_plan(){
 case "$1" in
  "$apply") [[ ! -e committed ]] && echo applied >committed || return 1;;
  "$inverse") [[ -e committed ]] || return 1
    if [[ $stuck != yes ]];then rm committed || return 1;fi;;
  *) return 1;;
 esac
 echo "$1" >>events
 echo CLEAN
}
scoped_defaults(){
 printf '%s' "$backend"
 if [[ -e committed ]];then printf '%s' "$settled";else printf '%s' "$initial";fi
}
tmsh(){
 [[ $# = 3 && $1 = -q && $2 = -c ]] || return 1
 case "$3" in
  'cd /; list recursive') scoped_defaults;;
  # Fail after the entire expected pool has been printed. Plausible bytes
  # cannot compensate for a failed read of the rest of the inventory.
  'cd /; list net vlan recursive') [[ ! -e committed || $fault != INVENTORY_FAILED ]];;
  'cd /; list ltm pool recursive')
    if ((tick==0));then printf '%s' "$checking";else printf '%s' "$settled";fi;;
  *) return 1;;
 esac
}
timeout(){ [[ $1 = -k && $2 = 1 && $3 = 6 && $4 = tmsh ]] && tmsh "$5" "$6" "$7"; }
sleep(){ [[ $1 = 2 ]] && ((++tick)); }
echo "PTY $first"
`].join('\n');

function options(t,state='down',stuck='no',fault=''){
 const cwd=mkdtempSync(join(tmpdir(),'studio-monitor-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 return {cwd,encoding:'utf8',timeout:20000,windowsHide:true,env:{...process.env,first:original,post,boot,fault,drifted:snapshot('e'),
  backend,initial:listing(),checking:listing('checking'),settled:listing(state),stuck,apply:change,inverse:undo}};
}
function trial(t,verb,code,end,state,stuck,fault){
 const opts=options(t,state,stuck,fault);
 const script=fixture+`
format=2
action=deploy
keys='ltm pool ${pool}'
monitor_keys='${pool}'
reverse_monitor_keys=''
forward=("$apply")
reverse=("$inverse")
original="$first"
untouched='${hash(backend)}'
(${guest}
)`;
 writeFileSync(join(opts.cwd,'fixture.sh'),script);
 const r=spawnSync(bash,['--noprofile','--norc','fixture.sh'],{...opts,input:'APPLY\n'+verb});
 assert.ifError(r.error);
 assert.equal(r.status,code,r.stderr+r.stdout);
 const encoded=s=>Buffer.from(backend+s).toString('base64');
 assert.deepEqual(r.stdout.trimEnd().split('\n'),['PTY '+original,'INFO '+boot+' '+hash(backend),
  encoded(listing()),'READY','APPLIED '+post,encoded(opts.env.settled),...end]);
 const retained=end.includes('RETAINED');
 assert.equal(readFileSync(join(opts.cwd,'events'),'utf8'),change+'\n'+(retained?'':undo+'\n'));
 assert.equal(existsSync(join(opts.cwd,'committed')),retained||stuck==='yes');
}

test('synthetic checking to down refuses RETAIN and restores on refusal or controller loss',{skip},t=>{
 trial(t,'RETAIN\n',94,['MONITOR_FAILED']);
 trial(t,'',93,['MONITOR_FAILED']);
});
test('synthetic RESTORE requires the original snapshot before acknowledging the inverse',{skip},t=>{
 trial(t,'RESTORE\n',0,['MONITOR_FAILED','RESTORED']);
 trial(t,'RESTORE\n',94,['MONITOR_FAILED'], 'down','yes');
});
test('synthetic stable up samples permit the same guest to retain a reversible change',{skip},t=>{
 trial(t,'RETAIN\n',0,['REVERSIBLE','RETAINED'],'up');
});
test('synthetic incomplete post-inventory forbids RETAIN even with valid pool bytes and a healthy monitor',{skip},t=>{
 trial(t,'RETAIN\n',94,['INVENTORY_FAILED'],'up','no','INVENTORY_FAILED');
 trial(t,'RESTORE\n',0,['INVENTORY_FAILED','RESTORED'],'up','no','INVENTORY_FAILED');
});

// Redirect only this isolated controller import's transport. Keep the real
// MCP requests, native/WASM review, generated arguments, guest and journal.
async function syntheticController(){
 const url=new URL('../lib/plan-mcp.mjs?synthetic-monitor',import.meta.url);
 const hook=registerHooks({resolve(specifier,context,next){
   if(context.parentURL===url.href&&specifier==='./plan-runtime.mjs')
     return {shortCircuit:true,url:'data:text/javascript,export const openGuest=(guest,code)=>guest(code)'};
   return next(specifier,context);
 }});
 try{return await import(url.href)}finally{hook.deregister()}
}

for(const [name,fault,stuck,probeFails,expected] of [
 ['failed monitor','','no',false,'SERVICE'],
 ['failed monitor and unconfirmed inverse','','yes',false,'RESTORING'],
 ['failed inventory','INVENTORY_FAILED','no',false,'READBACK'],
 ['failed inventory and unconfirmed inverse','INVENTORY_FAILED','yes',false,'RESTORING'],
 ['failed inventory and original service still unhealthy','INVENTORY_FAILED','no',true,'RESTORING'],
 ['inverse rejected after commit','POST_INVERSE','no',false,'DISPATCHING'],
 ['state drift after inverse rehearsal','POST_DRIFT','no',false,'DISPATCHING']
]){
 test('synthetic controller recovery for '+name,
  {skip:skip||(!existsSync(nativePath)&&'Requires the native review engine')},async t=>{
   const {callPlan}=await syntheticController();
   const opts=options(t,fault?'up':'down',stuck,fault);
   const db=new DatabaseSync(':memory:'),probes=[];
   t.after(()=>db.close());
   const host={db,actor:hash('operator'),target:hash('synthetic'),confirm(){},
     probe(phase){probes.push(phase);return !probeFails||probes.length<3},
     guest(code){
       const start=code.lastIndexOf('\nformat=2\nprofile_refs=');
       assert.ok(start>0&&code.endsWith('\n(\n'+guest+'\n)'));
       writeFileSync(join(opts.cwd,'fixture.sh'),fixture+code.slice(start));
       return spawn(bash,['--noprofile','--norc','fixture.sh'],opts);
     }};
   const {receipt,undo:inverse}=await callPlan('review',{change},host);
   assert.equal(inverse,undo);
   const deploy=callPlan('deploy',{receipt},host);
   const stages=['REVIEWED','DISPATCHING'];
   if(expected!=='DISPATCHING')stages.push('RESTORING');
   if(expected==='DISPATCHING'||expected==='RESTORING'){
     await assert.rejects(deploy,{message:expected==='DISPATCHING'?fault:probeFails?'SERVICE':'RESTORED'});
     const current=await callPlan('status',{},host);
     assert.equal(current.status,expected);
     assert.equal(current.receipt,receipt);
   }else{
     assert.deepEqual(await deploy,{status:'RECOVERED_FAILURE',reason:expected});
     assert.equal((await callPlan('status',{},host)).status,'AVAILABLE');
     stages.push('RESTORED');
   }
   const inverseAllowed=expected!=='DISPATCHING';
   assert.deepEqual(probes,Array(inverseAllowed&&stuck!=='yes'?3:2).fill('before'));
   assert.equal(readFileSync(join(opts.cwd,'events'),'utf8'),change+'\n'+(inverseAllowed?undo+'\n':''));
   const history=db.prepare('SELECT stage FROM history WHERE id=? ORDER BY rowid').all(receipt);
   assert.deepEqual(history.map(r=>r.stage),stages);
   await assert.rejects(callPlan('deploy',{receipt},host),/CONSUMED/);
   await assert.rejects(callPlan('rollback',{receipt},host),/CONSUMED/);
 });
}
