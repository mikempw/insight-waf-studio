// Closed, validation-only MCP scope. Neither caller input nor license text
// ever supplies a command. Only the eight currently absent module candidates
// on each enrolled profile may be staged. An inverse is a separate dry run.
import {execFile} from 'node:child_process';
import {lstatSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {pairedTransport} from './rc88-singletons.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';
import {requireMatch,requireStable,matched} from './rc91-local-admission.mjs';
const profiles=['asm,ltm','apm,ltm'];
const check=v=>{if(!v)throw Error('Unconfirmed module validation. Preserve both holds.')};
const hash=v=>createHash('sha256').update(v).digest('hex');
const quote=v=>"'"+v.replaceAll("'","'\\''")+"'";
const allowed=['afm','apm','asm','avr','cgnat','fps','gtm','pem','sslo'];
export function requests(modules){
 check(profiles.includes(modules));
 const candidates=allowed.filter(k=>!modules.split(',').includes(k));
 const groups=[];
 for(let n=1;n<=3;n++){
  function add(row,start){
   if(row.length===n){groups.push(row);return}
   for(let i=start;i<candidates.length;i++)add([...row,candidates[i]],i+1);
  }
  add([],0);
 }
 return groups;
}
const hints=['best','afm','apm','asm','avr','cgnat','fps','gtm','pem','sslo'];
// Diagnostic comparison for six inputs without any APM declaration.
// Only the isolated dry run on the second VE stages APM at none.
function capacityBatches(modules){
 check(profiles.includes(modules));
 const rows=[];
 for(const pair of [['afm','cgnat'],['afm','pem'],['cgnat','pem']]){
  const group=modules==='asm,ltm'?pair:[...pair,'asm'].sort();
  for(const level of ['nominal','minimum']){
   rows.push([group.join('+'),level,group]);
   if(modules==='apm,ltm')rows.push([group.join('+'),'without-apm-'+level,group]);
  }
 }
 return rows;
}
function batches(modules,capacity){
 if(capacity)return capacityBatches(modules);
 const rows=[];
 for(const group of requests(modules)){
  rows.push([group.join('+'),'nominal',group]);
  if(group.length===1)rows.push([group[0],'none',group]);
 }
 return rows;
}
export function provisionScript(modules){
 check(arguments.length===1);
 return buildScript(modules,false);
}
export function capacityScript(modules){
 check(arguments.length===1);
 return buildScript(modules,true);
}
function buildScript(modules,capacity){
 const plan=batches(modules,capacity);
 const probe=validatedProbe();
 const marker='decision="REJECTED $number"';
 check(probe.split(marker).length===2);
 const tagged=probe.replace(marker,marker+`
          if [[ "$number" = 01071008:3 && "\${response,,}" =~ (memory|[0-9]+[[:space:]]*mib) ]]; then
            decision+=" MEMORY"
          fi`);
 const lines=['IFS= read -r -t 10 expected || exit 69',capacity?tagged:probe,`
set -eo pipefail
unset LC_ALL
[[ "$mode" = PTY && "$first" = "$expected" ]] || exit 75
current(){
 tmsh -q list sys provision level </dev/null | awk '
  $1=="sys"&&$2=="provision"{module=$3}
  $1=="level"{if(!module||seen[module]++)exit 1;print module,$2;module=""}
 ' | sort
}
entitlements(){
 tmsh -q show sys license </dev/null | awk '
  {text=tolower($0)}
  text ~ /(^|[^a-z])(invalid|unlicensed|expired|revoked|not[[:space:]]+(licensed|valid))([^a-z]|$)/ {bad=1}
  text ~ /^[[:space:]]*active modules([[:space:]:]|$)/{heading++;next}
  heading {split("${hints.join(' ')}",words," ");for(i in words)if(text~("(^|[^a-z])"words[i]"([^a-z]|$)"))found[words[i]]=1}
  END{if(bad||heading!=1||!found["best"])exit 1;for(w in found)print w}
 ' | sort | paste -sd, -
}
levels=$(current) || exit 73
[[ "$levels" = '${[...allowed,'dos','ilx','lc','ltm','swg','urldb'].sort().map(m=>m+' '+(modules.split(',').includes(m)?'nominal':'none')).join('\n')}' ]] || exit 74
signals=$(entitlements) || exit 76
echo "WORDS $signals"
verify(){
 [[ "$(current)" = "$levels" ]] || exit 77
 [[ "$(snapshot)" = "$expected" ]] || exit 78
}
try_batch(){
 local ordinal=$1 result
 shift
 result=$(interactive_check "$@") || { echo "STOP $ordinal"; exit 79; }
 [[ "$(current)" = "$levels" ]] || exit 77
 echo "$ordinal $result"
}
verify`];
 for(const [i,[,level,group]] of plan.entries()){
  const isolated=level.startsWith('without-apm-');
  const cmds=group.map(m=>'modify sys provision '+m+' level '+level.replace('without-apm-',''));
  if(isolated)cmds.unshift('modify sys provision apm level none');
  lines.push('try_batch '+i+' '+cmds.map(quote).join(' '));
  if((i+1)%10===0)lines.push('verify');
 }
 lines.push('verify','[[ "$(entitlements)" = "$signals" ]] || exit 76','echo UNCHANGED');
 return lines.join('\n')+'\n';
}
export function confirmProvision(output,binding,capacity=false){
 const {snapshot,modules}=binding;
 const lines=output.split('\n');
 check(lines.shift()==='PTY '+snapshot);
 const signals=lines.shift();
 check(signals?.startsWith('WORDS '));
 const words=signals.slice(6).split(',');
 check(words.includes('best')&&same(words,hints.filter(k=>words.includes(k)).sort()));
 const rows=batches(modules,capacity).map(([id,level],i)=>{
  const line=lines.shift();
  const memory=capacity&&line?.endsWith('REJECTED 01071008:3 MEMORY');
  const m=/^(\d+) (CLEAN|INCONCLUSIVE|REJECTED (01[0-9a-fA-F]{6}:3))$/.exec(memory?line.slice(0,-7):line);
  check(m&&m[1]===String(i));
  return [id,level,memory?'01071008:3 MEMORY':m[3]?.toLowerCase()??(m[2]==='CLEAN'?'VALIDATED_DISCARDED':'UNCONFIRMED')];
 });
 check(same(lines,['UNCHANGED','']));
 return {modules,words,script:hash(buildScript(modules,capacity)),rows};
}
function trial(args,binding,capacity){
 const transport=pairedTransport(args,binding);
 const st=lstatSync(transport[1]);
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const script=buildScript(binding.modules,capacity);
 return new Promise((resolve,reject)=>{
  const child=execFile('/usr/bin/ssh',[...transport,'/bin/bash -c '+quote(script)],{timeout:1500000,maxBuffer:16384},(err,out)=>{
   try{
    if(err){
     const stop=/^STOP (\d+)$/m.exec(out)?.[1];
     console.error('Validation interrupted',binding.modules,err.code,stop??'guard');
    }
    check(!err);
    resolve(confirmProvision(out,binding,capacity));
   }catch(e){reject(e)}
  });
  child.stdin.on('error',()=>{});
  child.stdin.end(binding.snapshot+'\n');
 });
}
export async function maintenanceRequests(inputs,capacity){
 check(typeof capacity==='boolean'&&inputs.length===2&&inputs.every(([,b],i)=>b.modules===profiles[i]));
 const all=await Promise.allSettled(inputs.map(async pair=>trial(...pair,capacity)));
 check(all.length===2&&all.every(r=>r.status==='fulfilled'));
 return all.map(r=>r.value);
}
export function verifyProvisionResult(result,capacity=false){
 matched(result);
 check(result.purpose===(capacity?'capacity-check':'provision-check'));
 return verifyProvisionReports(result,capacity);
}
export function verifyProvisionReports(result,capacity){
 check(result.reports.length===2&&result.deviceWritesEnabled===false&&
  result.authorization==='STUDIO_OPERATOR'&&result.independentApprovalRequired===false&&
  result.provisioned===false&&result.licenseVerified===false);
 for(const [i,modules] of profiles.entries()){
  const {words,rows}=result.reports[i];
  const plan=batches(modules,capacity);
  check(rows.length===plan.length&&words.includes('best')&&same(words,hints.filter(k=>words.includes(k)).sort()));
  for(const [n,[id,level]] of plan.entries()){
   const row=rows[n];
   check(row.length===3&&row[0]===id&&row[1]===level&&typeof row[2]==='string'&&
     (/^(VALIDATED_DISCARDED|UNCONFIRMED|01[0-9a-f]{6}:3)$/.test(row[2])||capacity&&row[2]==='01071008:3 MEMORY'));
  }
  check(same(result.reports[i],{modules,words,script:hash(buildScript(modules,capacity)),rows}));
 }
 return result;
}
export async function checkProvisionPair(inspect,capacity=false){
 const first=inspect();
 requireMatch(first);
 console.error('Validating fixed module requests');
 const results=await Promise.allSettled(first.inputs.map(async pair=>trial(...pair,capacity)));
 const last=inspect();
 requireMatch(last);
 requireStable(first,last);
 check(results.every(r=>r.status==='fulfilled'));
 return verifyProvisionResult({...last.result,started:first.result.started,purpose:capacity?'capacity-check':'provision-check',
  deviceWritesEnabled:false,authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,
  provisioned:false,licenseVerified:false,reports:results.map(r=>r.value)},capacity);
}
