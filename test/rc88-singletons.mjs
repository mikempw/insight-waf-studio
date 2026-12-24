// Attended ASM + LTM inspection only. Validate the four historical RC46
// forward and combined batches. Discard is never evidence of live rollback.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {singletons} from './rc46-platform.mjs';

const ids=['ntp','analytics','urldb','sslo'];
const suite='e722963bad2976ab53e8914b0a90d6bd2f46a9047bcf99d1b6f1f8f42625a610';
const hash=x=>createHash('sha256').update(x).digest('hex');
const check=ok=>{if(!ok)throw Error('Singleton comparison unconfirmed. Preserve both holds.')};
const quote=x=>"'"+x.replaceAll("'","'\\''")+"'";
const snapshot=x=>typeof x==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [0-9a-f]{64}){3}$/.test(x);
function fixtures(){
 const rows=[...singletons];
 check(hash(JSON.stringify(rows))===suite);
 return rows.map(([,commands])=>commands);
}
export function singletonReference(){
 fixtures();
 return {result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',suite,
  accepted:ids.flatMap(id=>[id+'/forward',id+'/combined']),unchanged:true,
  outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false};
}
export function singletonScript(){
 const probe=['probe.sh','interactive.sh','transport-probe.sh'].map(name=>
  readFileSync(new URL('../offline/src/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
 check(hash(probe)==='8d97f2a49e12f928eaae5c5379817d9db7cbc958bd9ea8688e8de19dce3e63cc');
 const rows=fixtures();
 const setting=i=>'setting '+quote('list '+rows[i][0])+' '+quote(rows[i][1])+' || exit '+(81+i);
 const lines=['IFS= read -r -t 10 expected || exit 69',probe,`
set -eo pipefail
unset LC_ALL
[[ "$mode" = PTY && "$first" = "$expected" ]] || exit 75
stable(){
 local levels current
 levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) || exit 75
 [ "$levels" = asm,ltm ] || exit 75
 current=$(snapshot) || exit 75
 [ "$current" = "$expected" ] || exit 75
}
setting(){
 local value
 value=$(tmsh -q -c "$1" | sed '1d;$d' | awk '{$1=$1; print}' | paste -sd' ') || return 1
 [ "$value" = "$2" ]
}
stable`,...rows.map((_,i)=>setting(i))];
 for(const [i,[,,forward,undo]] of rows.entries()){
  for(const commands of [[forward],[forward,undo]]){
   lines.push(setting(i),'stable','interactive_check '+commands.map(quote).join(' ')+' || exit 76',
    'stable',setting(i));
  }
  lines.push('echo DISCARDED '+i);
 }
 lines.push(...rows.map((_,i)=>setting(i)),'stable','echo UNCHANGED');
 return lines.join('\n')+'\n';
}

export function singletonResult(run,expected){
 check(snapshot(expected));
 if(Number.isInteger(run.status)&&run.status>=81&&run.status<=84)
  throw Error('Effective '+ids[run.status-81]+' setting unavailable or changed. Preserve both holds.');
 if(run.status===75)throw Error('Singleton target state changed. Preserve both holds.');
 const lines=['PTY '+expected,...ids.flatMap((_,i)=>['CLEAN','CLEAN','DISCARDED '+i]),'UNCHANGED',''];
 check(run.status===0&&!run.signal&&!run.error&&run.stdout===lines.join('\n'));
 return singletonReference();
}

export function singletonTransport(args,binding){
 check(binding.modules==='asm,ltm');
 return pairedTransport(args,binding);
}
export function pairedTransport(args,binding){
 const {host,modules,snapshot:expected}=binding;
 check(isIPv4(host)&&['asm,ltm','apm,ltm'].includes(modules)&&snapshot(expected)&&Array.isArray(args));
 const socket=args[1],pins=args[10];
 check(typeof socket==='string'&&/^\/[a-zA-Z0-9_.\/-]+$/.test(socket)&&typeof pins==='string'&&
  /^-oUserKnownHostsFile=\/[a-zA-Z0-9_.\/-]+$/.test(pins));
 const fixed=['-S',socket,'-oBatchMode=yes','-oProxyCommand=false','-T','-F','/dev/null',
  '-oGlobalKnownHostsFile=/dev/null','-oStrictHostKeyChecking=yes','-oUpdateHostKeys=no',pins,
  '-oNumberOfPasswordPrompts=1','-oPreferredAuthentications=keyboard-interactive','--','root@'+host];
 check(args.length===fixed.length&&fixed.every((value,i)=>args[i]===value));
 return fixed;
}
export async function singletonChecks(args,binding){
 const fixed=singletonTransport(args,binding);
 let st;
 try{st=lstatSync(fixed[1])}catch{throw Error('Pinned singleton session unavailable. Preserve both holds.')}
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const command='/bin/bash -c '+quote(singletonScript());
 const run=spawnSync('/usr/bin/ssh',[...fixed,command],{encoding:'utf8',timeout:180000,maxBuffer:4096,
  input:binding.snapshot+'\n',stdio:['pipe','pipe','ignore']});
 return singletonResult(run,binding.snapshot);
}
