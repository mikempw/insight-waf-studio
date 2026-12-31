// Validation only, on the two original standalone profiles. The caller
// reserves management, binds the supervisor build and confirms each probe.
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {hash} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {fixedRuleControls} from '../lib/fixed-rule106.mjs';
import {stageProgram} from './extended106-trial.mjs';
import {accessRemedies} from './remedy107-access.mjs';
import {carrierRemedies} from './remedy107-carrier.mjs';
import {ruleRemedies} from './remedy107-rules.mjs';

const check=ok=>{if(!ok)throw Error('REMEDY_VALIDATION_UNCONFIRMED')};
const commands=[...ruleRemedies(),...accessRemedies(),...carrierRemedies()];
const {detached,listener}=fixedRuleControls;
const dc='gtm datacenter /Common/qa_dc { description qa }\n';
const link='gtm link /Common/qa_link { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }\n';
const directory='apm aaa ldap /Common/qa_ldap { address 192.0.2.22 admin-dn cn=reader,dc=example,dc=invalid';
const vip='ltm virtual /Common/qa_vip { destination /Common/192.0.2.80:80 ip-protocol tcp profiles { /Common/tcp { } /Common/http { } } rules { /Common/qa_rule } }\n';
const dns='gtm listener /Common/studio_dns_udp {\n    address 192.0.2.53\n    port 53\n    ip-protocol udp\n    profiles { /Common/dns { } /Common/udp { } }\n    vlans { /Common/studio_client }\n    vlans-enabled\n}\n';
const napt=ports=>'ltm lsn-pool /Common/qa_lsn { mode napt members { 192.0.2.0/28 } translation-port-range '+ports+' client-connection-limit 100 }\n';
const template=fields=>'sys application template /Common/qa_template { description qa actions { definition { '+fields+' } } }\n';
const declarations=[
 ['rule-detached',detached],
 ['rule-missing',listener.slice(detached.length)],
 ['rule-listener',listener],
 ['template-merge','sys application template /Common/qa_template { description qa }\n'],
 ['ldap-merge',directory+' }\n'],
 ['ldap-bind-merge',directory+' admin-encrypted-password @EPHEMERAL@ use-pool disabled }\n'],
 ['link-alone',link],['link-pair',dc+link],
 ['lsn-merge','ltm lsn-pool /Common/qa_lsn { members { 192.0.2.0/28 } }\n'],
 ['fps-merge','security anti-fraud profile /Common/qa_fps { description qa }\n'],
 ['pem-merge','pem policy /Common/qa_pem { description qa }\n'],
 ['dns-merge','gtm listener /Common/qa_dns_listener { address 198.51.100.25 port 53 }\n'],
 // Same fixed form values as the wizard and its worked examples.
 ['rule-vip-missing',vip],
 ['rule-vip',detached+vip],
 ['fps-form','security anti-fraud profile /Common/qa_fraud { description qa }\n'],
 ['pem-form','pem policy /Common/qa_subscriber { status enabled rules { qa_gate { precedence 10 gate-status enabled } } }\n'],
 ['napt-original',napt('4000-5000')],
 ['napt-range',napt('4000:5000')],
 ['dns-no-vlan',dns],
 ['dns-vlan','net vlan /Common/studio_client { tag 71 }\n'+dns],
 ['template-action',template('implementation { return }')],
 ['template-presentation',template('implementation { return } presentation { section configuration { string label } }')],
 ['telemetry-form','analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }\n'],
 ['telemetry-defaults','analytics global-settings { offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0 }\n']
];
export function remedyCases(){
 check(!arguments.length);
 return structuredClone({commands,declarations});
}
export const remedyScope=()=>hash(JSON.stringify(remedyCases()));
const expected='923115528a83df683143f13b64e4852d826f47db40110e98c19c60be5884e239';
const hostChecks=String.raw`
# No persistent configuration changes. Do not shadow an existing object.
tmsh -q -c 'cd /; list recursive' | awk '/studio_(dns_udp|client)|qa_(rule|web|vip|template|directory|request|ldap|link|dc|lsn|fraud|fps|subscriber|pem|dns_listener)/ {used=1} END {if(!NR||used)exit 1}' || exit 90
verify_file() (
 local f msg rc code value
 f=$(mktemp /var/tmp/studio.XXXXXXXX) || exit 91
 trap 'rm -f -- "$f"' EXIT
 printf %s "$2" | base64 -d > "$f" && [[ "$(digest < "$f")" = "$1" ]] || exit 92
 if grep -q '@EPHEMERAL@' "$f"; then
   value=$(openssl rand -hex 24) && [[ "$value" =~ ^[a-f0-9]{48}$ ]] || exit 93
   local template
   template=$(cat "$f") || exit 94
   printf '%s\n' "${'$'}{template/@EPHEMERAL@/$value}" > "$f" || exit 95
   unset template value
 fi
 rc=0
 msg=$(tmsh -q load sys config verify merge file "$f" 2>&1) || rc=$?
 rm -f -- "$f" && [[ ! -e "$f" ]] || exit 96
 trap - EXIT
 if [[ $rc = 0 && $msg =~ ^[[:space:]]*Validating[[:space:]]configuration[.][.][.][[:space:]]+"$f"[[:space:]]*$ ]];then
   echo ACCEPTED
 elif [[ $rc = 1 && ! $msg =~ [Ww]arning ]];then
   code=$(printf '%s\n' "$msg" | grep -Eo '^[0-9a-f]{8}:3:' | cut -d: -f1)
   if [[ $code =~ ^01[0-9a-f]{6}$ ]];then echo "REJECTED $code:3";else echo INCONCLUSIVE;fi
 else echo INCONCLUSIVE;fi
)
merge_probe(){
 local permit result
 IFS= read -r -u 3 -t 45 permit && [[ $permit = "CHECK $1" ]] || exit 97
 unchanged || exit 98
 result=$(verify_file "$2" "$3") && unchanged || exit 99
 echo "$1|$result|MERGE_ONLY"
}
`;

export function remedyProgram(ref){
 check(arguments.length===1&&remedyScope()===expected);
 const original=stageProgram(ref);
 const offset=original.indexOf('\nprobe_pair ');
 check(offset>0&&original.slice(0,offset).includes('probe_pair(){'));
 const start=original.slice(0,offset).replace(/^ result=\$\(interactive_check "\$@"\) \|\| .*exit 81$/m,
  ' result=$(interactive_check "$@") || exit 81');
 check(start.includes('result=$(interactive_check "$@") || exit 81'));
 const calls=commands.map(([id,f,u])=>{
  check(/^create [A-Za-z0-9_./,:={} " -]+$/.test(f)&&/^delete [A-Za-z0-9_./ -]+$/.test(u));
  return "probe_pair "+id+" '"+f+"' '"+u+"'";
 });
 for(const [id,text] of declarations)calls.push('merge_probe '+id+' '+hash(text)+' '+Buffer.from(text).toString('base64'));
 const ids=[...commands,...declarations].map(([id])=>id);
 check(new Set(ids).size===ids.length&&ids.every(id=>/^[a-z-]+$/.test(id)));
 const body=[start,hostChecks,...calls,'unchanged && echo UNCHANGED'].join('\n');
 check(!/submit cli transaction(?! validate-only)|commit_priority|load sys config(?! verify merge file)|save sys config/.test(body));
 return body;
}
const reply=/^(CLEAN|REJECTED 01[a-fA-F0-9]{6}:3|INCONCLUSIVE|STAGE_(SYNTAX(_UNEXPECTED|_INVALID)?|AMBIGUOUS|ERROR|OTHER)|SUBMIT_(WARNING|UNAVAILABLE|SYNTAX|UNSUPPORTED|SCRIPT|ERROR|FAILURE|OTHER|WHITESPACE))$/;
export function parseRemedy(index,line){
 const vector=[...commands,...declarations][index];
 check(Number.isInteger(index)&&vector&&typeof line==='string'&&line.length<120);
 const [id,forward,combined,...rest]=line.split('|');
 check(id===vector[0]&&!rest.length);
 if(index<commands.length){
  check(reply.test(forward)&&(forward==='CLEAN'?reply.test(combined):combined==='SKIPPED'));
  return {id,forward,combined};
 }
 check(combined==='MERGE_ONLY'&&/^(ACCEPTED|REJECTED 01[a-f0-9]{6}:3|INCONCLUSIVE)$/.test(forward));
 return {id,merge:forward};
}
export async function remedySurvey(guest,confirm,ref){
 check(arguments.length===3);
 const child=openGuest(guest,remedyProgram(ref)),closed=once(child,'close');
 const out=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const next=async()=> (await out.next()).value;
 const checks=[];
 try{
  check((await next())?.startsWith('PTY 17.5.1.6 0.0.25 nominal Standalone '+ref.running+' '));
  for(const [id] of [...commands,...declarations]){
   await confirm();
   child.stdin.write('CHECK '+id+'\n');
   checks.push(parseRemedy(checks.length,await next()));
  }
  child.stdin.end();
  check(await next()==='UNCHANGED'&&(await out.next()).done&&(await closed)[0]===0);
  return {result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',build:'0.0.25',modules:ref.modules,
   validationOnly:true,productionApproved:false,cleanup:true,checks};
 }finally{child.stdin.end();const [code]=await closed;if(code)console.error('Recovery exit',code)}
}
