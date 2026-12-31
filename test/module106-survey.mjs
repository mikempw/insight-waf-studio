// Attended transaction validation on the two disposable, isolated copies.
// The supervisor owns the VM identity, management reservation and copy
// lifetime. No caller-supplied names, addresses, commands or inverse text.
import {readFileSync} from 'node:fs';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {extendedOperation} from '../public/extended-operations.mjs';
import {hash} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {capacityScope,provisioningVectors,originals,trialProfile,reducedVectors,reducedScope} from './profile107.mjs';
import {cacheVectors,emptyCacheInventory} from './cache107.mjs';
import {accessVectors,accessScope} from './access107.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';

const modules='afm,asm,avr,gtm,ltm';
const check=x=>{if(!x)throw Error('MODULE_SURVEY_INCOMPLETE')};
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function sample(module,task){
 const op=extendedOperation(module,task);
 const forward=op.compile(op),name=op.kind+' '+op.object;
 check(forward.startsWith('create '+name+' ')&&op.parse(forward));
 return [forward,'delete '+name];
}
function batch(id,...pairs){
 return [id,pairs.map(([create])=>create),pairs.map(([,remove])=>remove).reverse()];
}

const pool=sample('gtm','DNS pool');
const address=sample('afm','Address list');
const rules=sample('afm','Rule list');
const fixtures=[
 batch('dns',sample('ltm-dns','DNS profile')),
 batch('cache',sample('ltm-dns','Cache')),
 batch('resolver',sample('ltm-dns','Resolver')),
 batch('datacenter',sample('gtm','Data center')),
 batch('gtm-pool',pool),
 batch('wide-ip',pool,sample('gtm','Wide IP')),
 batch('address-list',address),
 batch('rule-list',address,rules),
 batch('policy',address,rules,sample('afm','Firewall policy')),
 batch('analytics',sample('avr','Analytics profile')),
 batch('logging',sample('security','Logging profile')),
 batch('category',sample('urldb','Category')),
 batch('app',sample('app','Application service')),
 // Namespace control only. DoS is not independently provisioned here.
 batch('dos',sample('afm','DoS profile')),
 // rc30-topics.json records the field and value. The earlier named
 // parent returned 01020036. This detached control assumes no parent.
 batch('bot-strict',['create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled',
  'delete security bot-defense profile /Common/qa_bot'])
];
export const vectors=()=>structuredClone(fixtures);
export const surveyScope=()=>hash(JSON.stringify(fixtures));
const pin='5520b0698a35fd3aa3d995a867de1293d9032b6b8b7778cba1afcf603094e7a9';

export function surveyProgram(ref){
 check(arguments.length===1&&ref?.disposableCopy===true&&ref.modules===modules&&
  [ref.boot,ref.saved,ref.running].every(hex)&&surveyScope()===pin);
 return program(ref,fixtures,false);
}
export function capacityProgram(ref){
 check(arguments.length===1&&originals.includes(ref?.modules)&&!Object.hasOwn(ref,'disposableCopy')&&
  [ref.boot,ref.saved,ref.running].every(hex));
 return program(ref,provisioningVectors(ref.modules),true);
}
const combinedRows=[
 batch('filter',sample('swg','URL filter')),
 fixtures.find(([id])=>id==='bot-strict'),
 batch('lsn',sample('cgnat','LSN pool')),
 batch('napt',sample('cgnat','Translation settings')),
 batch('pem',sample('pem','Enforcement policy')),
 batch('fraud',sample('fps','Protection profile'))
];
// Second creation targets the identical object. Only a device verdict
// counts as a negative control. A staging failure remains unconfirmed.
const controls=combinedRows.flatMap(([id,forward,inverse])=>[
 [id,forward,inverse],[id+'-collision',[...forward,...forward],[...inverse,...inverse]]
]);
export const combinedVectors=()=>structuredClone(controls);
const activeControls=controls.filter(([id])=>/^(filter|bot-strict)(-collision)?$/.test(id));
export const activeVectors=()=>structuredClone(activeControls);
export const combinedSurveyScope=()=>hash(JSON.stringify([capacityScope(),trialProfile,activeControls]));
export function combinedSurveyProgram(ref){
 check(arguments.length===1&&ref?.disposableCopy===true&&ref.modules===trialProfile&&
  [ref.boot,ref.saved,ref.running,ref.point,ref.config,ref.target].every(hex));
 return program(ref,activeControls,false);
}
export function combinedSurvey(guest,confirm,ref){
 check(arguments.length===3&&typeof confirm==='function');
 return run(guest,confirm,ref,combinedSurveyProgram(ref),activeControls);
}
// Preserve the pinned prompt matcher. A licensed session must still pass
// the original exact check before opening even a validation transaction.
function surveyProbe(){
 const marker='{ echo INITIAL_PROMPT; exit 1; }';
 const probe=validatedProbe();
 check(probe.split(marker).length===2);
 return probe.replace(marker,`{
    if [[ "$prompt" = *"(ModuleNotLicensed::Active)"* ]];then echo MODULE_NOT_LICENSED;else echo INITIAL_PROMPT;fi
    exit 1
  }`);
}
function program(ref,fixtures,capacity){
 const lock=readFileSync(new URL('../lib/live-guard.sh',import.meta.url),'utf8')
  .replaceAll('\r\n','\n').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'');
 const commands=fixtures.map(([id,forward,inverse])=>{
  check(/^[a-z][a-z0-9-]*$/.test(id)&&forward.length===inverse.length&&forward.length>=1&&forward.length<=(capacity?8:3));
  const args=[...forward,...inverse];
  check(args.every(cmd=>capacity?/^modify sys provision [a-z]+ level (?:none|nominal)$/.test(cmd):/^(?:create|delete) [a-zA-Z0-9_./:{} -]{1,500}$/.test(cmd)));
  return 'probe_pair '+id+' '+forward.length+' '+args.map(cmd=>"'"+cmd+"'").join(' ');
 });
 const script=['set -o pipefail','boot='+ref.boot,'saved='+ref.saved,'running='+ref.running,
  lock,surveyProbe(),String.raw`
exec 3<&0 </dev/null
unset LC_ALL
expected=$first
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
levels(){
 tmsh -q list sys provision level | awk '
  /^sys provision / {
   if(inblock || NF!=4 || $4!="{" || seen[$3]++)exit 1
   name=$3;inblock=1;got=0;next
  }
  $1=="level" {
   if(!inblock || NF!=2 || got++)exit 1
   if($2=="nominal"){active[name]=1;n++}else if($2!="none")exit 1
   next
  }
  $1=="}" && NF==1 {if(!inblock || !got)exit 1;inblock=0;next}
  NF {exit 1}
  END {if(inblock || n!=${ref.modules.split(',').length} || ${ref.modules.split(',').map(m=>'!active["'+m+'"]').join(' || ')})exit 1}'
}
unchanged(){
 local actual
 guard_submission && levels && actual=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) &&
  [[ "$actual" = "$saved" ]]
}
[[ "$diagnostic" != MODULE_NOT_LICENSED ]] || exit 95
[[ $mode = PTY ]] || exit 90
[[ $first = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] || exit 91
unchanged || exit 80
discard(){
 local result
 result=$(interactive_check "$@") || [[ $result = STAGE ]] || exit 81
 [[ $result = CLEAN || $result = STAGE || $result = INCONCLUSIVE || $result =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] || exit 82
 echo "$result"
}
probe_pair(){
 local id=$1 n=$2 permit a b=SKIPPED
 shift 2
 (( $# == 2*n )) || exit 83
 IFS= read -r -u 3 -t 45 permit && [[ $permit = "CHECK $id" ]] || exit 83
 unchanged || exit 84
 a=$(discard "${'${@:1:n}'}") || exit 85
 unchanged || exit 86
 if [[ $a = CLEAN ]];then
  b=$(discard "$@") || exit 87
  unchanged || exit 88
 fi
 echo "$id|$a|$b"
}`,...commands,'unchanged && echo UNCHANGED'].join('\n');
 check(!/submit cli transaction(?! validate-only)|\bcommit(?:_\w+)?\b|\b(?:save|load) sys config/.test(script));
 return script;
}

export async function survey(guest,confirm,ref){
 check(arguments.length===3&&typeof confirm==='function');
 return run(guest,confirm,ref,surveyProgram(ref),fixtures);
}
// The original appliances exercise different controls. APM-dependent cases
// cannot establish a verdict on an ASM-only appliance, or vice versa.
export function originalVectors(modules){
 check(arguments.length===1&&originals.includes(modules));
 const feature=modules==='apm,ltm'?'filter':'bot-strict';
 return [...activeVectors().filter(([id])=>id===feature||id===feature+'-collision'),
  ...(feature==='filter'?accessVectors():[])];
}
export function originalScope(){
 check(arguments.length===0);
 return hash(JSON.stringify(['original-107',accessScope(),originals.map(m=>[m,originalVectors(m)])]));
}
export function originalProgram(ref){
 check(arguments.length===1&&originals.includes(ref?.modules)&&
  !Object.hasOwn(ref,'disposableCopy')&&[ref.boot,ref.saved,ref.running].every(hex));
 const script=program(ref,originalVectors(ref.modules),false);
 const queries=ref.modules==='apm,ltm'?
  ['apm url-filter','apm profile access','apm policy access-policy','apm aaa ldap','apm log-setting']:
  ['security bot-defense profile'];
 const inventory=['proposal_inventory(){',' local listing',...queries.flatMap(kind=>[
  ' listing=$(tmsh -q -c "list '+kind+'" </dev/null 2>&1) || return 1',
  ' [[ "$listing" != *qa_* && "$listing" != *Error:* && "$listing" != *Warning:* ]] || return 1',
  ...(kind==='apm log-setting'?[" grep -E '^apm log-setting (/Common/|Common/)?default-log-setting [{]' <<< \"$listing\" >/dev/null || return 1"]:[])
 ]),'}','proposal_inventory || exit 96'].join('\n');
 const marker='\nprobe_pair(){';
 check(script.split(marker).length===2);
 return script.replace(marker,'\n'+inventory+marker);
}
export function originalSurvey(guest,confirm,ref){
 check(arguments.length===3&&typeof confirm==='function');
 return run(guest,confirm,ref,originalProgram(ref),originalVectors(ref.modules));
}
// Empty inventory only. Neither retained-state probes nor caller-selected
// commands can be supplied to this original-profile validation tool.
export function dnsScope(){
 check(arguments.length===0);
 return hash(JSON.stringify(['dns-107',originals,emptyCacheInventory(),cacheVectors('empty')]));
}
export function dnsProgram(ref){
 check(arguments.length===1&&originals.includes(ref?.modules)&&
  !Object.hasOwn(ref,'disposableCopy')&&[ref.boot,ref.saved,ref.running].every(hex));
 const script=program(ref,cacheVectors('empty'),false);
 const guard='\nunchanged(){\n';
 check(script.split(guard).length===2);
 return script.replace(guard,'\n'+emptyCacheInventory()+guard+' cache_inventory || return 1\n');
}
export function dnsSurvey(guest,confirm,ref){
 check(arguments.length===3&&typeof confirm==='function');
 return run(guest,confirm,ref,dnsProgram(ref),cacheVectors('empty'));
}
export {capacityScope,reducedScope};
export function reducedSurvey(guest,confirm,ref){
 check(arguments.length===3&&typeof confirm==='function'&&originals.includes(ref?.modules)&&
  !Object.hasOwn(ref,'disposableCopy')&&[ref.boot,ref.saved,ref.running].every(hex));
 const rows=reducedVectors(ref.modules);
 return run(guest,confirm,ref,program(ref,rows,true),rows);
}
export function capacitySurvey(guest,confirm,ref){
 check(arguments.length===3&&typeof confirm==='function');
 return run(guest,confirm,ref,capacityProgram(ref),provisioningVectors(ref.modules));
}
async function run(guest,confirm,ref,script,fixtures){
 const expected='PTY 17.5.1.6 0.0.25 nominal Standalone '+ref.running+' ';
 const child=openGuest(guest,script),closed=once(child,'close');
 const out=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const next=async()=> (await out.next()).value;
 let phase='initial';
 const checks=[];
 const verdict=s=>typeof s==='string'&&/^(?:CLEAN|STAGE|INCONCLUSIVE|REJECTED 01[0-9a-fA-F]{6}:3)$/.test(s);
 try{
  const first=await next();
  check(first?.startsWith(expected)&&/^[a-f0-9]{64} [a-f0-9]{64}$/.test(first.slice(expected.length)));
  for(const [id] of fixtures){
   phase=id;
   check(await confirm()!==false);
   child.stdin.write('CHECK '+id+'\n');
   const [name,forward,combined,...extra]=(await next()||'').split('|');
   check(name===id&&!extra.length&&verdict(forward)&&(forward==='CLEAN'?verdict(combined):combined==='SKIPPED'));
   checks.push({id,forward,combined});
  }
  phase='close';
  child.stdin.end();
  check(await next()==='UNCHANGED'&&(await out.next()).done&&(await closed)[0]===0);
  return {result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',build:'0.0.25',modules:ref.modules,
   validationOnly:true,productionApproved:false,cleanup:true,checks};
 }catch(error){
  if(!child.stdin.writableEnded)child.stdin.end();
  const [status]=await closed;
  console.error('Survey incomplete',phase,Number.isInteger(status)?status:'interrupted',checks.length);
  if(status===95){
   console.error('Survey blocked by module license warning before validation');
   throw Error('MODULE_NOT_LICENSED');
  }
  throw error;
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  await closed;
 }
}
