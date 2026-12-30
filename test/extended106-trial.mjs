// A bounded MCP lab survey. No arbitrary commands, selectors or writes.
// STAGE is a TMSH refusal, never an acceptance or an MCPD rejection.
import {readFileSync} from 'node:fs';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {hash} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';

const create=(id,kind,name,body)=>[id,'create '+kind+' /Common/'+name+' '+body,'delete '+kind+' /Common/'+name];
const initial=[
 create('dns','ltm profile dns','studio_dns','defaults-from /Common/dns'),
 create('irule','ltm rule','qa_rule','{ when HTTP_REQUEST { return } }'),
 create('category','sys url-db url-category','qa_category','display-name qa'),
 create('logging','security log profile','qa_log','description qa'),
 create('dos','security dos profile','qa_dos','description qa'),
 create('address-list','security firewall address-list','qa_addr','addresses add { 192.0.2.17 }'),
 create('url-filter','apm url-filter','qa_filter','description qa'),
 create('cache','ltm dns cache transparent','studio_cache','description Regional'),
 create('resolver','ltm dns cache resolver','studio_resolver','description Regional'),
 create('analytics','ltm profile analytics','qa_avr','defaults-from /Common/analytics'),
 create('datacenter','gtm datacenter','studio_east','description East'),
 create('gtm-pool','gtm pool a','studio_dns_pool','load-balancing-mode fallback-ip fallback-ip 192.0.2.81'),
 create('fps','security anti-fraud profile','qa_fraud','description qa'),
 create('lsn','ltm lsn-pool','qa_lsn','mode napt members add { 192.0.2.0/28 } translation-port-range 4000-5000 client-connection-limit 100'),
 create('pem','pem policy','qa_subscriber','status enabled rules add { qa_gate { precedence 10 gate-status enabled } }'),
 create('access-policy','apm policy access-policy','qa_access','type access-policy'),
 create('access','apm profile access','qa_ap','log-settings add { /Common/default-log-setting }'),
 create('chain','ltm profile client-ssl','studio_chain','defaults-from /Common/clientssl chain /Common/ca-bundle.crt'),
 ['partition','create auth partition qa_studio','delete auth partition qa_studio'],
 ['ntp','modify sys ntp servers replace-all-with { time.example.invalid }','modify sys ntp servers none'],
 ['schedule','modify sys url-db download-schedule urldb status false','modify sys url-db download-schedule urldb status true'],
 ['syslog','modify sys syslog remote-servers add { qa_studio { host 192.0.2.18 remote-port 514 } }','modify sys syslog remote-servers delete { qa_studio }'],
 ['nameserver','modify sys dns name-servers add { 192.0.2.18 }','modify sys dns name-servers delete { 192.0.2.18 }'],
 ['telemetry','modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses replace-all-with { 192.0.2.18 } offbox-tcp-port 514','modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0']
];
const corrections=[
 create('chain-explicit','ltm profile client-ssl','studio_chain','defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key chain /Common/ca-bundle.crt'),
 create('chain-set','ltm profile client-ssl','studio_chain','defaults-from /Common/clientssl cert-key-chain add { default { cert /Common/default.crt key /Common/default.key chain /Common/ca-bundle.crt } }'),
 create('app','sys application service','qa_app','template none'),
 create('irule-body','ltm rule','qa_rule','when HTTP_REQUEST { return }'),
 ['dns-first','modify sys dns name-servers replace-all-with { 192.0.2.18 }','modify sys dns name-servers none'],
 ['dns-pair','modify sys dns name-servers replace-all-with { 192.0.2.18 }','modify sys dns name-servers replace-all-with { 192.0.2.19 }'],
 ['ntp-address','modify sys ntp servers replace-all-with { 192.0.2.17 }','modify sys ntp servers none'],
 create('template','sys application template','qa_template','description qa'),
 create('traffic-group','cm traffic-group','qa_group','description qa'),
 create('device-group','cm device-group','qa_group','type sync-only'),
 create('access-ldap','apm aaa ldap','qa_directory','use-pool disabled server 192.0.2.17'),
 create('per-request','apm policy access-policy','qa_request','type per-request'),
 create('bot-defense','security bot-defense profile','qa_bot','defaults-from /Common/bot-defense-balanced'),
 create('swg-profile','apm profile access','qa_swg','type swg-explicit'),
 create('link','gtm link','qa_link','datacenter /Common/qa_dc router-addresses add { 192.0.2.36 }'),
 create('rule-list','security firewall rule-list','qa_rules','description qa'),
 create('policy','security firewall policy','qa_policy','description qa')
];
// Compare the same four rejected operations under both literal spellings.
// The PTY is pinned to /Common. No alternate partition or body is accepted.
import {diagnosticVectors} from './module106-diagnostics.mjs';
const fixtures=corrections;
const spellings=['cache','resolver','app','dos'].flatMap(id=>{
 const [,create,remove]=[...initial,...corrections].find(row=>row[0]===id);
 const local=c=>c.replace('/Common/','');
 const pairs=[create,local(create)].flatMap((f,i)=>[remove,local(remove)].map((r,j)=>
  [id+'-'+(i?'relative':'absolute')+'-'+(j?'relative':'absolute'),f,r]));
 if(id!=='dos'){
  const expected=diagnosticVectors(id,'empty').filter(x=>x.commands.length===2).map(x=>[x.id,...x.commands]);
  if(JSON.stringify(pairs)!==JSON.stringify(expected))throw Error('SURVEY_VECTOR');
 }
 return pairs;
});
export const recoveryVectors=()=>structuredClone(spellings);
export const recoveryScope=()=>hash(JSON.stringify(['paired-spellings',spellings]));
export const vectors=group=>structuredClone(group==='initial'?initial:group==='corrections'?corrections:[]);
const check=x=>{if(!x)throw Error('SURVEY_INCOMPLETE')};
export const surveyScope=()=>hash(JSON.stringify(fixtures));
export function surveyProgram(ref){return program(ref,fixtures)}
export function recoveryProgram(ref){
 check(arguments.length===1&&['asm,ltm','apm,ltm'].includes(ref?.modules)&&!ref.disposableCopy);
 return program(ref,spellings);
}
import {stageVectors,stageDiagnostics,stageScope} from './stage106-cases.mjs';
const stages=stageVectors();
const detail='(STAGE_(ECHO|READ|PROMPT|SYNTAX|SYNTAX_UNEXPECTED|SYNTAX_INVALID|AMBIGUOUS|ERROR|OTHER)|'+
 'SUBMIT_(WARNING|UNAVAILABLE|SYNTAX|UNSUPPORTED|SCRIPT|ERROR|FAILURE|OTHER|WHITESPACE))';
export function stageProgram(ref){
 check(arguments.length===1&&['asm,ltm','apm,ltm'].includes(ref?.modules)&&!ref.disposableCopy);
 check(stageScope()==='7d5ed4f5ae4c54cc4485675dd59547197af25f7b60991e97d99e60b022be037e');
 return program(ref,stages);
}
export function stageSurvey(guest,confirm,ref){
 check(arguments.length===3);
 return run(guest,confirm,ref,stages,stageProgram(ref));
}
export {stageScope};
function program(ref,fixtures){
 const diagnostic=fixtures===stages;
 check([ref.boot,ref.saved,ref.running].every(s=>/^[a-f0-9]{64}$/.test(s)));
 const lock=readFileSync(new URL('../lib/live-guard.sh',import.meta.url),'utf8')
  .replaceAll('\r\n','\n').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'');
 const commands=fixtures.map(([id,forward,inverse])=>{
  check(/^[a-z-]+$/.test(id));
  check([forward,inverse].every(c=>(/^(?:modify|create|delete) [a-zA-Z0-9_./:{} -]{1,500}$/.test(c)&&!c.includes(' ilx '))||
   (diagnostic&&id==='irule-quoted'&&c==='create ltm rule /Common/qa_rule "when HTTP_REQUEST { return }"')));
  return "probe_pair "+id+" '"+forward+"' '"+inverse+"'";
 });
 const body=['set -o pipefail','boot='+ref.boot,lock,diagnostic?stageDiagnostics(validatedProbe()):validatedProbe(),`
exec 3<&0 </dev/null
unset LC_ALL
expected=$first
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
unchanged(){
 guard_submission && [[ $(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) = ${ref.saved} ]]
}
[[ $mode = PTY && $first = '17.5.1.6 0.0.25 nominal Standalone ${ref.running} '* ]] && unchanged || exit 80
discard(){
 local result
 result=$(interactive_check "$@") || [[ ${diagnostic?'$result =~ ^'+detail+'$':'$result = STAGE'} ]] || exit 81
 [[ $result = CLEAN || ${diagnostic?'$result =~ ^'+detail+'$':'$result = STAGE'} || $result = INCONCLUSIVE || $result =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] || exit 82
 echo "$result"
}
probe_pair(){
 local permit a b=SKIPPED
 IFS= read -r -u 3 -t 45 permit && [[ $permit = "CHECK $1" ]] || exit 83
 unchanged || exit 84
 a=$(discard "$2") || exit 85
 if [[ $a = CLEAN ]];then b=$(discard "$2" "$3") || exit 86;fi
 unchanged || exit 87
 echo "$1|$a|$b"
}`,...commands,'unchanged && echo UNCHANGED'].join('\n');
 check(!/submit cli transaction(?! validate-only)|commit_priority/.test(body));
 return body;
}
export function survey(guest,confirm,ref){
 return run(guest,confirm,ref,fixtures,surveyProgram(ref));
}
export function recoverySurvey(guest,confirm,ref){
 check(arguments.length===3);
 return run(guest,confirm,ref,spellings,recoveryProgram(ref));
}
async function run(guest,confirm,ref,fixtures,script){
 const child=openGuest(guest,script),closed=once(child,'close');
 const out=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const next=async()=> (await out.next()).value;
 const checks=[];
 try{
  check((await next())?.startsWith('PTY 17.5.1.6 0.0.25 nominal Standalone '+ref.running+' '));
  for(const [id] of fixtures){
   await confirm();
   child.stdin.write('CHECK '+id+'\n');
   const [name,forward,combined,...extras]=(await next()||'').split('|');
   check(name===id&&!extras.length&&[forward,combined].every(x=>/^(CLEAN|STAGE|INCONCLUSIVE|SKIPPED|REJECTED 01[\da-f]{6}:3)$/i.test(x)||
    (fixtures===stages&&new RegExp('^'+detail+'$').test(x))));
   check(forward!=='SKIPPED'&&((forward==='CLEAN')===(combined!=='SKIPPED')));
   checks.push({id,forward,combined});
  }
  child.stdin.end();
  check(await next()==='UNCHANGED'&&(await out.next()).done&&(await closed)[0]===0);
  return {result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',build:'0.0.25',modules:ref.modules,
   validationOnly:true,productionApproved:false,cleanup:true,checks};
 }finally{child.stdin.end();const [code]=await closed;if(code)console.error('Recovery exit',code)}
}
