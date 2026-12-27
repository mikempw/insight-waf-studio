// Synthetic TMSH listings. The mock clock advances on sleep and the timeout
// stub checks the complete fixed read command without starting a real tmsh.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const helper=readFileSync(new URL('../lib/plan-monitor.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
const target='/Common/studio_trial_pool';
const pool=(name,state='up',second='up')=>`ltm pool ${name} {
    members {
        Common/qa_backend_a:pcsync-https {
            address 198.18.78.4
            priority-group 10
            session monitor-enabled
            state ${state}
        }
        Common/qa_backend_b:18081 {
            address 198.18.78.5
            session monitor-enabled
            state ${second}
        }
    }
    monitor Common/tcp
}
`;
const good=pool(target.slice(1));
const second=pool('/Tenant/app/pool');
const keys=target+'|/Tenant/app/pool';
const goal='17.5.1.6 0.0.25 nominal Standalone '+['1','2','3'].map(v=>v.repeat(64)).join(' ');
function run(listings,{targets=target,rollback=false,ready=0,readStatus=0,max=0}={}){
 const env={...process.env,monitor_keys:targets,goal,rollback:rollback?'yes':'no',ready:String(ready),
  readStatus:String(readStatus),max:String(max),last:String(listings.length-1)};
 listings.forEach((value,i)=>env['reading'+i]=value);
 const input=helper+`
tick=0
checks=0
timeout(){
 [[ $# = 7 && $1 = -k && $2 = 1 && $3 = 6 && $4 = tmsh && $5 = -q && $6 = -c && $7 = 'cd /; list ltm pool recursive' ]] || return 91
 ((last>=0)) || return 92
 local key=reading$((tick>last?last:tick))
 printf '%s' "\${!key}"
 return "$readStatus"
}
sleep(){
 [[ $# = 1 && $1 = 2 ]] || return 93
 ((++tick))
 if ((max && tick>=max));then SECONDS=$((SECONDS+41));fi
}
same(){
 [[ $# = 1 && $1 = "$goal" ]] || return 94
 ((++checks))
 (( tick>=ready ))
}
if [[ $rollback = yes ]];then wait_monitors "$goal";else wait_monitors;fi
status=$?
printf '%s %s' "$tick" "$checks" >&2
exit "$status"
`;
 const result=spawnSync(bash,['--noprofile','--norc','-s'],{input,encoding:'utf8',env,timeout:20000,windowsHide:true});
 assert.ifError(result.error);
 assert.equal(result.stdout,'');
 assert.match(result.stderr,/^\d+ \d+$/);
 return [result.status,...result.stderr.split(' ').map(Number)];
}
test('checking then down never passes, and both retries and elapsed time are bounded',{skip},()=>{
 const checking=pool(target,'checking'),down=pool(target,'down');
 assert.deepEqual(run([checking,down]),[1,15,0]);
 assert.deepEqual(run([good,down],{max:3}),[1,3,0]);
 assert.deepEqual(run([down,good],{max:2}),[1,2,0]);
});
test('every member of each exact pool must be up in two consecutive identical samples',{skip},()=>{
 const peer=pool('Common/studio_trial_pool_extra','down');
 const unhealthy=second.replace('state up','state unavailable');
 const unknown=good.replace('state up','state unknown');
 const changed=good.replace('priority-group 10','priority-group 15');
 const disabled=good.replace('session monitor-enabled','session user-disabled');
 const samples=[good+unhealthy,unknown+second,disabled+second,good+second,changed+second,changed+second];
 assert.deepEqual(run(samples.map(x=>peer+x),{targets:keys}),[0,5,0]);
 assert.deepEqual(run([good,good.replace('            state up\n',''),good,good]),[0,3,0]);
 assert.deepEqual(run([good+peer,good+peer.replaceAll('state up','state unknown')]),[0,1,0]);
});
test('malformed, missing or unconfirmed monitor data cannot count as healthy',{skip},()=>{
 for(const listing of ['',second,good+good,good.trimEnd(),good.replace('state up','state up\n            state down'),
  good.replace('Common/qa_backend_b:18081','Common/qa_backend_a:pcsync-https'),
  good.replace('monitor Common/tcp','monitor none'),good.replace(/    members \{[\s\S]*    monitor/,'    monitor')]){
  assert.deepEqual(run([listing]),[1,0,0]);
 }
 for(const targets of ['Common/studio_trial_pool',target+'|'+target,target+'|/Common/missing',target+'|'])
  assert.deepEqual(run([good],{targets}),[1,0,0]);
 assert.deepEqual(run([good],{readStatus:1}),[1,0,0]);
});
test('rollback requires the prior digest after monitor health settles, including removal',{skip},()=>{
 const rollback=true;
 assert.deepEqual(run([pool(target,'checking'),good],{rollback,ready:4}),[0,4,3]);
 assert.deepEqual(run([good],{rollback,ready:8,max:3}),[1,3,2]);
 assert.deepEqual(run([],{rollback,ready:2,targets:''}),[0,2,3]);
 assert.deepEqual(run([],{targets:''}),[0,0,0]);
});
