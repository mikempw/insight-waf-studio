// Synthetic protocol only. No SSH session or BIG-IP is used.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {nativePath} from '../lib/plan-runtime.mjs';
import {hash} from '../lib/live-verify.mjs';
import {guard,guardPreflight,wafScope} from './attended-waf.mjs';
import {explicitCreate,explicitDelete} from './attended-waf-explicit.mjs';
import {fixtures} from './rc46-lab.mjs';

const all=await fixtures(),rows=[all[32],all[44]];
test('the grant binds the exact two RC.46 declarations and all seven ordered deletes',()=>{
 assert.equal(hash(JSON.stringify(rows)),wafScope);
 assert.equal(rows[0].text.replace('blocking-mode enabled','blocking-mode disabled'),rows[1].text);
 assert.equal(rows[0].undo.length,7);
 assert.deepEqual(rows[0].undo,rows[1].undo);
 assert.notEqual(hash(JSON.stringify([...rows].reverse())),wafScope);
 assert.notEqual(hash(JSON.stringify(rows.map(r=>({...r,undo:r.undo.slice(1)})))),wafScope);
});
test('strict Rust and WASM agree on both fixed declarations and their supplied inverse',
 {skip:!existsSync(nativePath)&&'Requires the native review engine'},guardPreflight);

test('wrong scope, guest, SSH options or regular file instead of a socket fail before confirmation',async()=>{
 const addr='192.0.2.9',socket=fileURLToPath(import.meta.url);
 const guest=['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+addr];
 const ref={name:'F5BIGIP1',modules:'asm,ltm',boot:hash('boot'),running:hash('running'),saved:hash('saved'),target:hash(addr)};
 const confirm=()=>assert.fail('unexpected confirmation');
 for(const patch of [{name:'F5BIGIP2'},{modules:'apm,ltm'},{boot:'00'},{saved:null},{running:'*'},{target:hash('other')}]){
   await assert.rejects(guard(guest.with(4,'missing-socket'),null,confirm,{...ref,...patch}),/WAF_SCOPE/);
 }
 for(const altered of [guest,guest.with(6,'-oProxyCommand=true'),guest.with(8,'admin@'+addr),guest.slice(1)])
   await assert.rejects(guard(altered,null,confirm,ref),/WAF_SCOPE/);
});

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const rc46=read('rc46-lab.sh');
const commands=rows[0].undo.join('; ')+'; ';
const script=['set -o pipefail',
 'objects=('+rows[0].undo.map(c=>"'"+c.slice(7)+"'").join(' ')+')',
 'hashes=('+rows.map(r=>hash(r.text)).join(' ')+')',
 'blobs=('+rows.map(r=>Buffer.from(r.text).toString('base64')).join(' ')+')',
 `
declaration=${hash(rows[1].text.split('\n')[1]+'\n')}
create='${explicitCreate}'
remove='${explicitDelete}'
check_export(){ [[ $fault != wrong_export ]] || return 44; }
exec 3<<<"$answers"
sha256sum(){ if [[ $# = 2 ]];then echo stable;else command sha256sum "$@";fi; }
digest(){ sha256sum | awk '{print $1}'; }
saved=$(echo stable | digest)
running=$(echo initial | digest)
check_lock(){ :; }
guard_submission(){ same "$expected"; }
snapshot(){
 local d=$running
 if [[ -e loaded || -e orphan ]];then d=changed;fi
 echo "17.5.1.6 0.0.25 nominal Standalone $d ltm network"
}
interactive_check(){ [[ ( $# = 7 || ( $# = 1 && ( $1 = "$remove" ) ) ) && $fault != inverse ]] && echo CLEAN; }
mktemp(){ command mktemp local.XXXXXXXX; }
sleep(){ :; }
tmsh(){
 case "$*" in
   '-q list asm policy') if [[ -e loaded || $fault = occupied ]];then echo guard;fi;;
   '-q list sys provision level') printf 'sys provision asm {\\n    level nominal\\n}\\nsys provision ltm {\\n    level nominal\\n}\\n';;
   '-q -c cd /; list recursive')
    echo initial
    if [[ -e loaded ]];then
     for k in "\${objects[@]}";do echo "$k {";echo '}';done
     [[ $detached = yes ]] || echo 'ltm virtual-address Common/198.51.100.91 { }'
     if [[ $fault = drift ]];then echo 'ltm node Common/foreign { }';fi
    fi
    if [[ -e orphan ]];then echo 'security bot-defense asm-profile Common/ASM_qa_guard {';echo '}';fi;;
   '-q -c cd /; list net vlan '*) ;;
   '-q load sys config verify merge file '*) [[ $fault != verify ]];;
   '-q -c create asm policy '*) [[ $3 = "$create" ]] || return 1; echo load >>events;echo loaded >loaded;;
   '-q load sys config merge file '*) echo load >>events;echo loaded >loaded;;
   '-q list asm policy /Common/qa_guard blocking-mode')
    if [[ $fault = mode ]];then echo mismatch;else printf 'asm policy qa_guard {  \\n    blocking-mode %s  \\n}\\n' "$mode";fi;;
   '-q -c list '*)
    echo "\${3#list } {"
    if [[ $3 = 'list ltm virtual /Common/qa_service' ]];then
     if [[ $fault != binding ]];then echo '        Common/qa_enforce { }';fi
     if [[ $fault != websecurity ]];then echo '        Common/websecurity { }';fi
    fi
    if [[ $3 = 'list ltm policy /Common/qa_enforce' ]];then
     if [[ $fault = policy ]];then echo '        policy Common/qa_other';else echo '        policy Common/qa_guard';fi
    fi
    echo '}';;
   '-q -c delete '*)
    [[ $3 = "$commands" || ( $detached = yes && $3 = "$remove; " ) ]] || return 1
    echo remove >>events
    [[ $fault != uncertain ]] || return 1
    rm loaded
    if [[ $fault = bot ]];then echo residue >orphan;fi;;
   '-q create asm policy /Common/qa_guard active blocking-mode enabled policy-builder disabled encoding utf-8') echo create >>events;;
   '-q publish asm policy /Common/qa_guard') echo publish >>events;;
   '-q delete asm policy /Common/qa_guard') echo delete >>events;rm orphan;;
   *) return 1;;
 esac
}
`,rc46.slice(rc46.indexOf('reconcile_asm(){'),rc46.indexOf('finish(){')),read('attended-waf.sh')].join('\n');

function run(fault,answers='LOAD\nREMOVE\n'.repeat(4)){
 const cwd=mkdtempSync(join(tmpdir(),'studio-guard-'));
 try{
  const r=spawnSync(bash,['--noprofile','--norc','-s'],{cwd,env:{...process.env,answers,fault,commands},
   encoding:'utf8',windowsHide:true,timeout:45000,input:script});
  assert.ifError(r.error);
  const log=join(cwd,'events');
  return {status:r.status,output:r.stdout,events:existsSync(log)?readFileSync(log,'utf8'):'',
   dirty:existsSync(join(cwd,'loaded'))||existsSync(join(cwd,'orphan'))};
 }finally{rmSync(cwd,{recursive:true,force:true})}
}

test('synthetic replacement restores all four baselines including an owned generated BOT profile',{skip},()=>{
 const output=[32,44,'create',32].map(id=>'VERIFIED '+id+'\n'+(id===44?'MISMATCH disabled enabled':'READBACK '+(id==='create'?'disabled':'enabled'))+'\nRESTORED '+id+'\n').join('');
 for(const fault of ['clean','bot']){
  const events=('load\nremove\n'+(fault==='bot'?'create\npublish\ndelete\n':'')).repeat(4);
  const r=run(fault);
  r.output=r.output.replace(/^SHAPE ASM [a-zA-Z0-9_ /{}-]{1,140}\n/gm,'');
  assert.deepEqual(r,{status:0,output,events,dirty:false});
 }
});
test('synthetic missing bindings, wrong policy, mode and inverse failures trigger cleanup without success',{skip},()=>{
 assert.deepEqual(run('wrong_export'),{status:93,output:'VERIFIED 32\nSHAPE ASM EXPORT_44\n',events:'load\nremove\n',dirty:false});
 for(const fault of ['binding','websecurity','policy','mode','inverse']){
  const r=run(fault);
  r.output=r.output.replace(/^SHAPE (ASM|VIRTUAL|POLICY) [a-zA-Z0-9_ /{}-]{1,140}\n/gm,'');
  assert.deepEqual(r,{status:fault==='inverse'?89:87,output:'VERIFIED 32\n',events:'load\nremove\n',dirty:false},fault);
 }
});
test('synthetic occupied scope and rejected verification never load, and uncertain deletion is never retried',{skip},()=>{
 for(const [fault,status] of [['occupied',73],['verify',82]])
  assert.deepEqual(run(fault),{status,output:'',events:'',dirty:false});
 assert.deepEqual(run('clean','NO'),{status:84,output:'VERIFIED 32\n',events:'',dirty:false});
 for(const fault of ['drift','uncertain']){
  const r=run(fault);
  assert.equal(r.status,98);
  assert.equal(r.events,fault==='drift'?'load\n':'load\nremove\n');
  assert.equal(r.dirty,true);
  assert.doesNotMatch(r.output,/RESTORED/);
 }
});
