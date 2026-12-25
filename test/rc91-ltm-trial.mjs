// Attended validation only. A combined transaction never proves that
// deletion after a separate commit will restore configuration or traffic.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {execFile,spawnSync} from 'node:child_process';
import {pairObserver} from './rc88-trial.mjs';
import {pairedTransport} from './rc88-singletons.mjs';
import {ltmBatches,correctedBatches} from './rc91-ltm-batches.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const quote=x=>"'"+x.replaceAll("'","'\\''")+"'";
export function replayLtm(){
 const bin='offline/bin/linux-x86_64/bigip-offline';
 assert.equal(hash(readFileSync(bin)),'6d7d1fc9935d7609ab42d529cb5aed903159607addb3682a6e0feb590ac25c04');
 for(const row of [...ltmBatches().rows,...correctedBatches().rows]){
  const job={operation:'verify',mode:'transaction',strict:true,target:'17.5.1.6',
   base:'sys global-settings { hostname lab.example.invalid }\n',
   change:row.forward.join('\n'),rollback:row.undo.join('\n')};
  const proc=spawnSync(bin,['review','-'],{input:JSON.stringify(job),timeout:5000});
  const report=JSON.parse(proc.stdout);
  const corrected=correctedBatches().rows.some(x=>x.sha256===row.sha256);
  assert.equal(proc.status,corrected?0:2);
  assert.equal(report.status,corrected?'PASS':'REVIEW');
  assert.equal(report.manual_rollback.matches_baseline,true);
  assert.equal(report.rollback_gate.verified,corrected);
  assert.equal(report.staged_count,row.forward.length);
 }
}

// The combined monitor transaction can be rejected even though both
// constituent lifecycles validate. Keep the rejection as a separate result.
const missing='MCPD_01020036_3_MONITOR_MISSING';
export function vectors(){
 const trials=[];
 for(const [prefix,group] of [['original',ltmBatches()],['alternative',correctedBatches()]]){
  for(const {index,forward,undo} of group.rows){
   const add=(stage,commands,monitor=false)=>trials.push({id:prefix+'-'+index+'-'+stage,commands,monitor});
   add('forward',forward);
   const custom=forward[0].startsWith('create ltm monitor https ');
   if(custom){
    add('combined',forward.concat(undo),true);
    add('detached',forward.concat(['modify ltm pool /Common/qa_pool monitor /Common/https'],undo),true);
    add('service',forward.concat(undo.slice(0,-1)));
    add('monitor',[forward[0],undo.at(-1)],true);
    if(prefix==='alternative'){
     const existing=forward.slice(1).map(c=>c.replace('monitor /Common/qa_health','monitor /Common/https'));
     add('builtin',existing);
     add('builtinundo',existing.concat(undo.slice(0,-1)));
    }
   }else add('combined',forward.concat(undo));
  }
 }
 return trials;
}
export function ltmScript(){
 const probe=['probe.sh','interactive.sh','transport-probe.sh'].map(file=>
  readFileSync(new URL('../offline/src/'+file,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
 assert.equal(hash(probe),'8d97f2a49e12f928eaae5c5379817d9db7cbc958bd9ea8688e8de19dce3e63cc');
 // Code and fixed diagnostic categories only. Never log a device prompt.
 const diagnostic=probe.replace('echo SUBMIT;',`if [[ "$prompt" =~ ([a-fA-F0-9]{8}):([0-9]{1,2}): ]]; then
    code="MCPD_\${BASH_REMATCH[1]}_\${BASH_REMATCH[2]}"
    case "$prompt" in
     *qa_health*) field=MONITOR;;
     *qa_service*) field=VIRTUAL;;
     *qa_pool*) field=POOL;;
     *qa_a*|*qa_b*) field=NODE;;
     *persist*) field=PERSISTENCE;;
     *monitor*) field=MONITOR;;
     *) field=OTHER;;
    esac
    case "$prompt" in
     *referenc*|*"in use"*|*"is used"*) cause=REFERENCE;;
     *"not found"*|*"does not exist"*) cause=MISSING;;
     *"already exists"*) cause=EXISTS;;
     *"transaction"*) cause=TRANSACTION;;
     *) cause=OTHER;;
    esac
    echo "\${code}_\${field}_\${cause}"
   elif [[ "$prompt" = *"Syntax Error"* ]]; then echo SYNTAX; else echo SUBMIT; fi;`);
 const script=['IFS= read -r -t 10 expected || exit 69',diagnostic,`
set -eo pipefail
unset LC_ALL
[[ "$mode" = PTY && "$first" = "$expected" ]] || exit 75
empty(){
 local objects
 objects=$(tmsh -q -c 'cd /;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive') || exit 75
 [[ -z "$objects" ]] || exit 75
}
trial(){
 local id="$1" allow="$2" outcome
 shift 2
 [[ "$(snapshot)" = "$expected" ]] || exit 75
 outcome=$(interactive_check "$@") || {
  [[ "$allow" = monitor && "$outcome" = "${missing}" ]] || { echo "FAILED $id $outcome"; exit 76; }
  [[ "$(snapshot)" = "$expected" ]] || exit 75
  echo "REJECTED $id $outcome"
  return 0
 }
 [[ "$outcome" = CLEAN ]] || exit 77
 [[ "$(snapshot)" = "$expected" ]] || exit 75
 echo "DISCARDED $id"
}
empty`];
 for(const {id,commands,monitor} of vectors()){
  assert.ok(commands.every(c=>/^(create|modify|delete) ltm [a-zA-Z0-9._:/{} -]{1,700}$/.test(c)));
  script.push('trial '+id+' '+(monitor?'monitor':'clean')+' '+commands.map(quote).join(' '));
 }
 return script.join('\n')+'\nempty\necho UNCHANGED\n';
}
export function confirmLtm(stdout,snapshot){
 const lines=stdout.split('\n');
 const check=ok=>{if(!ok)throw Error('LTM receipt incomplete')};
 check(lines.shift()==='PTY '+snapshot);
 const rejected=[];
 for(const {id,monitor} of vectors()){
  const result=lines.shift();
  if(result==='DISCARDED '+id)continue;
  check(monitor&&result==='REJECTED '+id+' '+missing);
  rejected.push(id);
 }
 check(lines.join('\n')==='UNCHANGED\n');
 return rejected;
}
function runOne(args,binding){
 const transport=pairedTransport(args,binding);
 const st=lstatSync(transport[1]);
 assert.ok(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 return new Promise((resolve,reject)=>{
  const child=execFile('/usr/bin/ssh',[...transport,'/bin/bash -c '+quote(ltmScript())],
   {timeout:880000,maxBuffer:8192},(error,stdout)=>{
    if(error){
     const reason=stdout.match(/^FAILED (?:original|alternative)-[0-9]+-[a-z]+ [A-Z0-9_]+$/m)?.[0];
     if(reason)console.error(binding.modules,reason);
     reject(Error('LTM validation incomplete'));
     return;
    }
    try{resolve(confirmLtm(stdout,binding.snapshot))}catch(e){reject(e)}
   });
  child.stdin.on('error',()=>{});
  child.stdin.end(binding.snapshot+'\n');
 });
}
export async function ltmTrial(host,pins,sockets,anchor,args){
 replayLtm();
 const {observe,bind,samples}=pairObserver(host,pins,sockets,anchor,args,true);
 observe();
 const inputs=[bind(0),bind(1)];
 const results=await Promise.allSettled(inputs.map(input=>runOne(...input)));
 observe();
 assert.ok(results.every(r=>r.status==='fulfilled'));
 const {suite,rows}=ltmBatches();
 const outcomes=results.map(r=>r.value);
 return {result:'OBSERVED',purpose:'ltm-discard',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
  started:samples[0].started,finished:samples[1].finished,suite,
  profiles:inputs.map(([,b])=>b.modules),originals:rows.length,alternatives:5,perProfile:vectors().length,
  vectorDigest:hash(JSON.stringify(vectors())),rejected:outcomes,rejectionCode:missing,
  evidence:hash(JSON.stringify(['rc91/ltm',samples,suite,vectors(),outcomes])),validationOnly:true,unchanged:true,
  quarantines:2,rollbackVerified:false,serviceRecoveryVerified:false,historicalRecoveryVerified:false,
  exclusiveWriterProven:false,reentryAuthorized:false,deploymentEnabled:false};
}

export function checkLtmReceipt(receipt){
 const {started,finished,evidence,rejected}=receipt;
 assert.equal(rejected.length,2);
 for(const ids of rejected){
  assert.deepEqual(ids,vectors().filter(r=>r.monitor&&ids.includes(r.id)).map(r=>r.id));
 }
 assert.ok(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>0&&
  started<finished&&finished-started<=1800000&&finished<=Date.now());
 assert.match(evidence,/^[a-f0-9]{64}$/);
 assert.deepEqual(receipt,{result:'OBSERVED',purpose:'ltm-discard',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
  started,finished,suite:ltmBatches().suite,profiles:['asm,ltm','apm,ltm'],originals:29,alternatives:5,perProfile:vectors().length,
  vectorDigest:hash(JSON.stringify(vectors())),rejected,rejectionCode:missing,
  evidence,validationOnly:true,unchanged:true,quarantines:2,rollbackVerified:false,serviceRecoveryVerified:false,
  historicalRecoveryVerified:false,exclusiveWriterProven:false,reentryAuthorized:false,deploymentEnabled:false});
}
