// Fixed validate-only projections of RC46 merge declarations. The filter's
// recorded recovery requires four modules. No discard changes that scope.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {exactFields} from '../lib/incident-review.mjs';
import {namespaceScript88} from './rc88-readback.mjs';
import {selectCases} from './ve-corpus.mjs';
import {groups} from './rc29-module-groups.mjs';
import {teardown} from './qualification-recovery.mjs';
import recovery from './rc46-recovery.json' with {type:'json'};
import filter from './rc46-filter.json' with {type:'json'};

const families=new Map([['apm url-filter','FILTER'],['apm resource webtop','WEBTOP'],
 ['apm policy access-policy','POLICY'],['apm profile access','PROFILE'],['apm log-setting','LOG']]);
const hash=x=>createHash('sha256').update(x).digest('hex');
const quote=x=>"'"+x.replaceAll("'","'\\''")+"'";
const check=ok=>{if(!ok)throw Error('Access validation unconfirmed. Preserve both holds.')};
const snapshot=x=>typeof x==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone( [0-9a-f]{64}){3}$/.test(x);
function fixtures(extras){
 check(typeof extras==='boolean');
 const suite=extras?'11cd9b88ab56f9eb456ec7885c21ccda8ff7f4561136e835fa2cf9504610041a':
  'e3e0998c6ff19392b79cc7c2122c71f66b1757c2849ab9b3652f7845091c093d';
 const cases=extras?selectCases('apm-controls'):[];
 const rows=extras?[['webtop',cases[6].text],['typed',cases[8].text],['caption',cases[9].text]]:
  [['url-filter',groups.filtering.inputs.swg+'\n']];
 const batches=rows.flatMap(([id,text])=>{
  const undo=teardown(text).split('\n');
  const modules=extras?'apm,ltm':'apm,asm,ltm,swg';
  const key='17.5.1.6/0.0.25/'+modules+'/'+hash(text);
  check(extras?recovery.some(([k,method,n])=>k===key&&method==='live'&&n===undo.length):
   filter.length===1&&filter[0][0]===key&&filter[0][1]===undo.length);
  const forward=text.trimEnd().split('\n').map(line=>
   'create '+line.replace(' { ',' ').slice(0,-2).replace('log-settings {','log-settings add {'));
  return [{label:id+'/forward',commands:forward},{label:id+'/combined',commands:[...forward,...undo]}];
 });
 // Both exact command vectors and their ordering must match the reviewed set.
 check(hash(JSON.stringify(batches.map(b=>b.commands)))===suite);
 return {batches,suite};
}
const controls=['typed/combined','caption/combined'];
function reference(extras){
 const {batches,suite}=fixtures(extras);
 return {result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:'apm,ltm',suite,
  accepted:batches.map(b=>b.label).filter(x=>!controls.includes(x)),
  rejected:extras?controls.map(label=>({label,code:'01070295:3'})):[],unchanged:true,outcome:'VALIDATED_ONLY',
  rollbackVerified:false,deploymentEnabled:false};
}
export const accessReference=()=>reference(false);
export const accessExtrasReference=()=>reference(true);

export function diagnosticProbe(probe){
 // Only release an MCPD error number and fixed categories, never a prompt.
 return probe.replace('echo SUBMIT; exit 1;',`if [[ "$prompt" =~ ([0-9a-fA-F]{8}:[0-9]{1,2}): ]]; then
        code=\${BASH_REMATCH[1]}
        if [[ "$code" == 01070295:3 && "$prompt" == *"Default system profile"*qa_ap* && "$prompt" == *"[batch mode]$normal" ]]; then
          echo DEFAULT_PROFILE
          exit 1
        fi
        object=OTHER
        [[ "$prompt" != *qa_missing* && "$prompt" != *qa_policy* ]] || object=POLICY
        [[ "$prompt" != *qa_ap* ]] || object=PROFILE
        case "$prompt" in
          *not*found*|*not*exist*|*was*deleted*) reason=MISSING;;
          *referenc*|*in*use*|*associated*) reason=REFERENCE;;
          *already*exist*) reason=EXISTS;;
          *) reason=OTHER;;
        esac
        echo "SUBMIT $code $object $reason"
      else echo SUBMIT; fi; exit 1;`);
}

export function accessScript(extras=false){
 const {batches}=fixtures(extras);
 const probe=['probe.sh','interactive.sh','transport-probe.sh'].map(name=>
  readFileSync(new URL('../offline/src/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
 check(hash(probe)==='8d97f2a49e12f928eaae5c5379817d9db7cbc958bd9ea8688e8de19dce3e63cc');
 const diagnostic=diagnosticProbe(probe);
 const lines=['IFS= read -r -t 10 expected || exit 69',diagnostic,`
set -eo pipefail
unset LC_ALL
[[ "$mode" = PTY && "$first" = "$expected" ]] || exit 75
stable(){
 local levels current
 levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m,$2}' | sort | paste -sd, -) || exit 75
 [ "$levels" = 'apm nominal,ltm nominal' ] || exit 75
 current=$(snapshot) || exit 75
 [ "$current" = "$expected" ] || exit 75
}
${namespaceScript88()}
available(){
 local listing
 [ "$(namespace "$1")" = READABLE ] || exit "$2"
 listing=$(tmsh -q -c "list $1" 2>&1) || exit "$2"
 [[ "$listing" != *qa_* && "$listing" != *'Error:'* && "$listing" != *'Warning:'* ]] || exit "$2"
 if [ "$1" = 'apm log-setting' ]; then
  grep -E '^apm log-setting (/Common/|Common/)?default-log-setting [{]' <<< "$listing" >/dev/null || exit "$2"
 fi
}
stable`];
 for(const [i,{commands}] of batches.entries()){
  const required=commands.filter(c=>c.startsWith('create ')).map(c=>c.slice(7,c.indexOf(' /Common/')));
  if(required.includes('apm profile access'))required.push('apm log-setting');
  const guards=required.map(family=>{
   check(families.has(family));
   return 'available '+quote(family)+' '+(91+[...families.keys()].indexOf(family));
  });
  const negative=controls.includes(batches[i].label);
  const invoke='interactive_check '+commands.map(quote).join(' ');
  lines.push(...guards,'stable',...(negative?[
   'result=$('+invoke+') && exit '+(81+i),
   '[[ "$result" == DEFAULT_PROFILE ]] || { echo "$result"; exit '+(81+i)+'; }',
   'echo DEFAULT_PROFILE']:[invoke+' || exit '+(81+i)]),
   ...guards,'stable','echo '+(negative?'REJECTED ':'DISCARDED ')+i);
 }
 return lines.join('\n')+'\necho UNCHANGED\n';
}

export function accessResult(run,expected,extras=false){
 check(snapshot(expected));
 const report=reference(extras);
 const labels=fixtures(extras).batches.map(b=>b.label);
 const failure=run.status-81;
 if(Number.isInteger(failure)&&failure>=0&&failure<labels.length){
  const stage=run.stdout?.trimEnd().split('\n').at(-1);
  const detail=['INITIAL_PROMPT','NO_BATCH','STAGE','SUBMIT','DISCARD','RESULT','QUIT','TRAILING','EXIT'].includes(stage)||/^SUBMIT [a-fA-F0-9]{8}:[0-9]{1,2} (PROFILE|POLICY|OTHER) (MISSING|REFERENCE|EXISTS|OTHER)$/.test(stage)?' '+stage:'';
  throw Error('Access '+labels[failure]+detail+' unconfirmed. Preserve both holds.');
 }
 if(run.status===75)throw Error('Access target changed. Preserve both holds.');
 const family=[...families.values()][run.status-91];
 if(family)throw Error('Access '+family+' unavailable. Preserve both holds.');
 const lines=['PTY '+expected,...labels.flatMap((label,i)=>controls.includes(label)?['DEFAULT_PROFILE','REJECTED '+i]:['CLEAN','DISCARDED '+i]),'UNCHANGED',''];
 check(run.status===0&&!run.signal&&!run.error&&run.stdout===lines.join('\n'));
 return report;
}

export function accessTransport(args,binding){
 check(exactFields(binding,['host','modules','snapshot'])&&isIPv4(binding.host)&&
  binding.modules==='apm,ltm'&&snapshot(binding.snapshot)&&Array.isArray(args));
 const socket=args[1],pins=args[10];
 check(typeof socket==='string'&&/^\/[a-zA-Z0-9_.\/-]+$/.test(socket)&&typeof pins==='string'&&
  /^-oUserKnownHostsFile=\/[a-zA-Z0-9_.\/-]+$/.test(pins));
 const fixed=['-S',socket,'-oBatchMode=yes','-oProxyCommand=false','-T','-F','/dev/null',
  '-oGlobalKnownHostsFile=/dev/null','-oStrictHostKeyChecking=yes','-oUpdateHostKeys=no',pins,
  '-oNumberOfPasswordPrompts=1','-oPreferredAuthentications=keyboard-interactive','--','root@'+binding.host];
 check(args.length===fixed.length&&fixed.every((v,i)=>args[i]===v));
 return fixed;
}
async function execute(args,binding,extras){
 const fixed=accessTransport(args,binding);
 let st;
 try{st=lstatSync(fixed[1])}catch{throw Error('Pinned access session unavailable. Preserve both holds.')}
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const command='/bin/bash -c '+quote(accessScript(extras));
 const run=spawnSync('/usr/bin/ssh',[...fixed,command],{encoding:'utf8',timeout:180000,maxBuffer:4096,
  input:binding.snapshot+'\n',stdio:['pipe','pipe','ignore']});
 return accessResult(run,binding.snapshot,extras);
}
export const accessChecks=(args,binding)=>execute(args,binding,false);
export const accessExtras=(args,binding)=>execute(args,binding,true);
