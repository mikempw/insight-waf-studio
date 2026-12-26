// Fixed validation-only paired trial. No supplied TMSH, credential or SSH
// destination is read from a CLI or MCP argument. Nothing is committed.
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {execFile} from 'node:child_process';
import {isDeepStrictEqual} from 'node:util';
import {pairedTransport} from './rc88-singletons.mjs';
import {pairObserver} from './rc88-trial.mjs';
import {editorRows,profileRows,routeRows} from '../public/recorded-batches.mjs';

const check=ok=>{if(!ok)throw Error('Transient validation incomplete')};
const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=data=>hash(JSON.stringify(data));
const quote=x=>"'"+x.replaceAll("'","'\\''")+"'";
const probePin='8d97f2a49e12f928eaae5c5379817d9db7cbc958bd9ea8688e8de19dce3e63cc';
const vectorPin='219376df026cc4b34f1fabb4db5a831da34de1158d64de36b6256c3c8267df1c';
const trials=[
 [routeRows,'certificate','default.key','missing.key'],
 [profileRows,'self','vlan /Common/qa_edge allow-service','vlan /Common/missing allow-service'],
 [profileRows,'listener','/Common/qa_tls { context','/Common/missing { context'],
 [routeRows,'tls-attach','/Common/clientssl { context','/Common/missing { context'],
 [editorRows,'create-pool','/Common/node:8080','/Common/missing:8080']
];
export function transientVectors(){
 check(arguments.length===0);
 const rows=[];
 for(const [source,name,before,after] of trials){
  for(const stage of ['change','cleanup']){
   const hits=source.filter(r=>r.id===name&&r.kind===stage);
   check(hits.length===1);
   const commands=hits[0].commands.slice();
   const original=commands.join('\n');
   check(original.split(before).length===2);
   const missing=original.replace(before,after).split('\n');
   rows.push({id:name+'-'+stage+'-original',commands},{id:name+'-'+stage+'-missing',commands:missing});
  }
 }
 check(rows.length===20&&new Set(rows.map(r=>digest(r.commands))).size===20);
 check(rows.every(r=>r.commands.every(c=>/^(?:create|modify|delete) (?:ltm|net) [a-zA-Z0-9._:/{} -]{1,700}$/.test(c))));
 check(digest(rows)===vectorPin);
 return rows;
}

// Retain the pinned PTY and echo checks. A validation error must return
// to batch mode and complete the same explicit discard as a success.
export function validatedProbe(){
 const source=['probe.sh','interactive.sh','transport-probe.sh'].map(file=>
  readFileSync(new URL('../offline/src/'+file,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
 check(hash(source)===probePin);
 const old=`    send_line 'submit cli transaction validate-only' && read_prompt &&
      [[ "$prompt" = "[batch mode]$normal" ]] || { echo SUBMIT; exit 1; }`;
 check(source.split(old).length===2&&source.split('  echo CLEAN').length===2);
 return source.replace(old,`    send_line 'submit cli transaction validate-only' && read_prompt || exit 1
    [[ "$prompt" = *"[batch mode]$normal" ]] || exit 1
    if [[ "$prompt" != "[batch mode]$normal" ]]; then
      decision=INCONCLUSIVE
      # TMOS may prepend a transaction failure banner. Accept only one
      # standalone severity-3 MCPD code, never a warning or mixed response.
      local response=\${prompt%"[batch mode]$normal"}
      if [[ "$response" =~ (^|[[:space:]:])(01[0-9a-fA-F]{6}:3):[[:space:]]*[^[:space:]] ]]; then
        local number=\${BASH_REMATCH[2]} other=\${response/"\${BASH_REMATCH[2]}:"/}
        if ! [[ "$response" =~ [Ww][Aa][Rr][Nn][Ii][Nn][Gg]: || "$other" =~ [[:xdigit:]]{8}:[0-9]{1,2}: ]]; then
          decision="REJECTED $number"
        fi
      fi
    fi`).replace('  local candidate','  local candidate decision=CLEAN')
   .replace('  echo CLEAN','  echo "$decision"');
}
export function transientScript(){
 check(arguments.length===0);
 const script=['IFS= read -r -t 10 expected || exit 69',validatedProbe(),`
set -eo pipefail
unset LC_ALL
[[ "$mode" = PTY && "$first" = "$expected" ]] || exit 75
empty(){
 local objects
 objects=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list net route recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive' 2>/dev/null) || exit 75
 [[ -z "$objects" ]] || exit 75
 # No pre-existing fixture profiles or missing references. Never emit device text.
 tmsh -q -c 'cd /; list recursive' 2>/dev/null | awk '
   /\\/Common\\/(qa_tls|qa_ssl_file|qa_edge|missing|missing[.]key)([[:space:]}:]|$)/ { used=1 }
   $1=="ltm" && $2=="profile" && $4 ~ /^(qa_tls|qa_ssl_file|missing)$/ { used=1 }
   $1=="sys" && $2=="file" && $3=="ssl-key" && $4=="missing.key" { used=1 }
   END { if(!NR || used) exit 1 }' || exit 75
}
trial(){
 local id="$1" outcome
 shift
 [[ "$(snapshot)" = "$expected" ]] || exit 75
 outcome=$(interactive_check "$@") || exit 76
 [[ "$(snapshot)" = "$expected" ]] || exit 75
 if [[ "$outcome" = CLEAN ]]; then
  echo "DISCARDED $id"
 elif [[ "$outcome" = INCONCLUSIVE ]]; then
  echo "INCONCLUSIVE $id"
 elif [[ "$outcome" =~ ^REJECTED[[:space:]](01[[:xdigit:]]{6}:3)$ ]]; then
  echo "REJECTED $id \${BASH_REMATCH[1]}"
 else exit 77; fi
}
empty`];
 for(const {id,commands} of transientVectors())script.push('trial '+id+' '+commands.map(quote).join(' '));
 return script.join('\n')+'\nempty\n[[ "$(snapshot)" = "$expected" ]] || exit 75\necho UNCHANGED\n';
}

function checkedRow(id,row){
 check(Array.isArray(row)&&row.length===3&&row[0]===id);
 const [,outcome,code]=row;
 check((['ACCEPTED','INCONCLUSIVE'].includes(outcome)&&code===null)||
  (outcome==='MCPD_REJECTED'&&typeof code==='string'&&/^01[0-9a-f]{6}:3$/.test(code)));
 return row;
}
export function confirmTransient(stdout,snapshot){
 check(typeof snapshot==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/.test(snapshot));
 check(typeof stdout==='string'&&stdout.length<=8192);
 const lines=stdout.split('\n');
 check(lines.shift()==='PTY '+snapshot);
 const rows=transientVectors().map(({id})=>{
  const line=lines.shift();
  if(line==='DISCARDED '+id)return [id,'ACCEPTED',null];
  if(line==='INCONCLUSIVE '+id)return [id,'INCONCLUSIVE',null];
  const match=/^REJECTED ([a-z-]+) (01[0-9a-fA-F]{6}:3)$/.exec(line);
  check(match&&match[1]===id);
  return checkedRow(id,[id,'MCPD_REJECTED',match[2].toLowerCase()]);
 });
 check(lines.join('\n')==='UNCHANGED\n');
 return rows;
}

const fixed=Object.freeze({result:'OBSERVED',purpose:'transient-discard',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
 vectorDigest:vectorPin,perProfile:20,validationOnly:true,unchanged:true,quarantines:2,rollbackVerified:false,
 serviceRecoveryVerified:false,historicalRecoveryVerified:false,exclusiveWriterProven:false,
 reentryAuthorized:false,deploymentEnabled:false});
const profiles=['asm,ltm','apm,ltm'];
export function checkTransientReceipt(receipt){
 const {started,finished,evidence,reports}=receipt;
 check(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>0&&
  started<finished&&finished<=Date.now()&&finished-started<=1800000);
 check(typeof evidence==='string'&&/^[a-f0-9]{64}$/.test(evidence)&&evidence!==vectorPin);
 check(Array.isArray(reports)&&reports.length===2);
 const vectors=transientVectors();
 for(const rows of reports){
  check(Array.isArray(rows)&&rows.length===vectors.length);
  vectors.forEach(({id},i)=>checkedRow(id,rows[i]));
 }
 check(isDeepStrictEqual(receipt,{...fixed,profiles,started,finished,evidence,reports}));
 return receipt;
}

function runOne(args,binding,script){
 const transport=pairedTransport(args,binding);
 const st=lstatSync(transport[1]);
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 return new Promise((resolve,reject)=>{
  const child=execFile('/usr/bin/ssh',[...transport,'/bin/bash -c '+quote(script)],
   {timeout:360000,maxBuffer:8192},(error,stdout)=>{
    if(error){reject(Error('Transient validation incomplete'));return}
    try{resolve(confirmTransient(stdout,binding.snapshot))}catch{reject(Error('Transient result incomplete'))}
   });
  child.stdin.on('error',()=>{});
  child.stdin.end(binding.snapshot+'\n');
 });
}
export async function transientTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 const script=transientScript();
 const {observe,bind,samples}=pairObserver(host,pins,sockets,anchor,args,true);
 observe();
 const inputs=[bind(0),bind(1)];
 check(isDeepStrictEqual(inputs.map(([,b])=>b.modules),profiles));
 const results=await Promise.allSettled(inputs.map(async pair=>runOne(...pair,script)));
 observe();
 check(results.every(r=>r.status==='fulfilled'));
 const reports=results.map(r=>r.value);
 return checkTransientReceipt({...fixed,profiles:profiles.slice(),started:samples[0].started,finished:samples[1].finished,
  reports,evidence:digest(['rc91/transient',samples,vectorPin,hash(script),reports])});
}
