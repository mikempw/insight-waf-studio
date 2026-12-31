// Row 42. Attended, validate-only candidate transactions. No mail, traffic,
// credentials, deployment, retained settings, or proof of rollback.
// Grammar reference only. The recorded target provides the field vocabulary.
// https://clouddocs.f5.com/cli/tmsh-reference/v16/modules/analytics/analytics_http_scheduled-report.html
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual as same} from 'node:util';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {stageDiagnostics} from './stage106-cases.mjs';
import {surveyProgram} from './module106-survey.mjs';

const check=ok=>{if(!ok)throw Error('REPORT_SURVEY_UNCONFIRMED')};
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const modules='afm,asm,avr,gtm,ltm';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const topics=read('rc30-topics.json'),evidence=read('../evidence/module-106-live.json');
const smtp='sys smtp-server /Common/mail';
const report='analytics http scheduled-report /Common/studio_http';
const mail='create '+smtp+' smtp-server-host-name 127.0.0.1 smtp-server-port 65252 from-address studio@example.invalid';
const create='create '+report+' first-time now predefined-report-name "Top blocked URLs" frequency every-24-hours include-total enabled email-addresses add { review@example.invalid } smtp-config /Common/mail';
const change='modify '+report+' frequency every-6-hours';
const restore='modify '+report+' frequency every-24-hours';
const cleanup=['delete '+report,'delete '+smtp];
const rows=[
 ['mail',[mail]],
 ['missing-mail',[create]],
 ['disabled',[create.replace('smtp-config /Common/mail','smtp-config none')]],
 ['baseline',[mail,create]],
 ['duplicate',[mail,create,create]],
 ['change',[mail,create,change]],
 ['restore',[mail,create,change,restore]],
 ['cleanup',[mail,create,change,restore,...cleanup]]
];
export function reportVectors(){
 check(!arguments.length);
 return structuredClone(rows);
}
export function reportFixture(){
 check(!arguments.length&&hash(topics)==='306c8a19d702b48d0d2957e36af0d3ce4f0ee2fb7dbdba105c5f12588fd3fc7d'&&
  hash(evidence)==='48f9b3f66feaca5b6d1d7381ba5f681aa969813473ad56362997e99baa9416fc');
 const vocabulary=JSON.parse(topics),history=JSON.parse(evidence);
 const fields=vocabulary.topics['analytics http scheduled-report'];
 check(vocabulary.unchanged&&vocabulary.version==='17.5.1.6'&&vocabulary.build==='0.0.25'&&
  fields.frequency.includes('every-24-hours')&&fields.frequency.includes('every-6-hours')&&
  fields['include-total'].includes('enabled')&&Object.hasOwn(fields,'smtp-config'));
 for(const slot of [1,2])check(history.trials.some(t=>t.slot===slot&&t.disposableCopy&&t.managementRestored&&
  t.baselineMatched&&t.result.modules===modules&&t.result.wave==='reports'));
 return hash(JSON.stringify(['107/http-schedule/validation',modules,rows,hash(topics),hash(evidence),
  ...['report107-survey.mjs','module106-survey.mjs','stage106-cases.mjs','../lib/live-guard.sh'].map(file=>hash(read(file)))]));
}
const control=String.raw`
gtm_bytes(){
 [[ -f /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]] && digest </config/bigip_gtm.conf
}
original_gtm=$(gtm_bytes) && [[ "$original_gtm" =~ ^[0-9a-f]{64}$ ]] || exit 91
clean_report(){
 local data snapshot_gtm
 unchanged && snapshot_gtm=$(gtm_bytes) && [[ "$snapshot_gtm" = "$original_gtm" ]] &&
 tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
 tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}' &&
 data=$(tmsh -q -c 'cd /Common; list sys smtp-server; list analytics http scheduled-report' </dev/null 2>&1) &&
 [[ -z "$data" ]]
}
probe(){
 local id=$1 n=$2 permit result
 shift 2
 (( $#==n )) || exit 93
 IFS= read -r -u 3 -t 45 permit && [[ $permit == "CHECK $id" ]] || exit 94
 clean_report || exit 95
 result=$(interactive_check "$@") || exit 96
 [[ "$result" =~ ^(CLEAN|REJECTED[[:space:]]01[[:xdigit:]]{6}:3|INCONCLUSIVE|STAGE_(SYNTAX(_UNEXPECTED|_INVALID)?|AMBIGUOUS|ERROR|OTHER)@[1-9][0-9]?|SUBMIT_(WARNING|UNAVAILABLE|SYNTAX|UNSUPPORTED|SCRIPT|ERROR|FAILURE|OTHER|WHITESPACE))$ ]] || exit 97
 clean_report || exit 97
 printf '%s|%s\n' "$id" "$result"
}
`;
export function reportProgram(ref){
 check(arguments.length===1&&ref?.disposableCopy===true&&['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&
  ref.modules===modules&&[ref.boot,ref.point,ref.running,ref.saved,ref.target,ref.config].every(digest)&&
  same(Object.keys(ref).sort(),['boot','config','disposableCopy','modules','name','point','running','saved','target']));
 reportFixture();
 const parts=surveyProgram(ref).split('\ndiscard(){');
 check(parts.length===2);
 const start=stageDiagnostics(parts[0])
  .replace('local staged=0 failure=','local staged=0 failure= ordinal=0')
  .replace('for cmd in "$@"; do','for cmd in "$@"; do\n      ((++ordinal))')
  .replace('        decision=INCONCLUSIVE\n        break','        failure="$failure@$ordinal"\n        decision=INCONCLUSIVE\n        break')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null")
  .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 check(start.includes('failure="$failure@$ordinal"')&&start.includes('((++ordinal))')&&
  start.includes('delete cli transaction')&&start.includes('submit cli transaction validate-only')&&
  start.includes('guard_submission && levels &&')&&start.includes('timeout --foreground'));
 const cases=rows.map(([id,commands])=>{
  check(/^[a-z-]+$/.test(id)&&commands.every(line=>/^(?:create|modify|delete) (?:analytics http scheduled-report|sys smtp-server) [A-Za-z0-9_./@{}" -]{1,400}$/.test(line)));
  return 'probe '+id+' '+commands.length+' '+commands.map(line=>"'"+line+"'").join(' ');
 });
 const script=[start,control,...cases,'clean_report && echo UNCHANGED'].join('\n');
 check(!/submit cli transaction(?! validate-only)|\bcommit(?:_\w+)?\b|\b(?:load|save) sys config|modify sys provision|\b(?:passwd|password|username)\b/.test(script));
 return script;
}

const verdict=/^(?:CLEAN|REJECTED 01[0-9a-fA-F]{6}:3|INCONCLUSIVE|STAGE_(?:SYNTAX(?:_UNEXPECTED|_INVALID)?|AMBIGUOUS|ERROR|OTHER)@[1-9][0-9]?|SUBMIT_(?:WARNING|UNAVAILABLE|SYNTAX|UNSUPPORTED|SCRIPT|ERROR|FAILURE|OTHER|WHITESPACE))$/;
function parse(line,id,count){
 check(typeof line==='string'&&line.length<=96&&!/[\r\n]/.test(line));
 const [name,result,...extra]=line.split('|');
 check(!extra.length&&name===id&&verdict.test(result));
 if(result.startsWith('STAGE_'))check(Number(result.split('@')[1])<=count);
 return result;
}
export async function reportSurvey(guest,confirm,ref){
 check(arguments.length===3&&typeof confirm==='function'&&process.platform==='linux');
 const [args,copy]=structuredClone([guest,ref]);
 const socket=args[4],host=args[8]?.slice(5);
 check(isIPv4(host)&&hash(host)===copy.target&&typeof socket==='string'&&/^\/[a-zA-Z0-9_./-]+$/.test(socket)&&
  same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host]));
 const identity=()=>{
  const info=lstatSync(socket);
  check(realpathSync(socket)===socket&&info.isSocket()&&info.uid===process.getuid()&&(info.mode&0o077)===0);
  return [info.dev,info.ino];
 };
 const original=identity();
 const permit=async id=>check(await confirm(id)===true&&same(guest,args)&&same(ref,copy)&&same(identity(),original));
 const program=reportProgram(copy);
 await permit('begin');
 const child=openGuest(args,program),closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 const checks=[];
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
   first.split(' ')[5]===copy.running);

  for(const [id,commands] of rows){
   await permit(id);
   child.stdin.write('CHECK '+id+'\n');
   checks.push({id,verdict:parse(await next(),id,commands.length)});
  }
  child.stdin.end();
  check(await next()==='UNCHANGED'&&(await lines.next()).done&&(await closed)[0]===0);
  await permit('complete');
  return {version:'17.5.1.6',build:'0.0.25',result:'OBSERVED',status:'DISCARDED',scope:reportFixture(),
   modules,disposableCopy:true,checks,validationOnly:true,cleanup:true,rollbackVerified:false,
   deliveryVerified:false,productionApproved:false,deploymentEnabled:false};
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  await closed;
 }
}
