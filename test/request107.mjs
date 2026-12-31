// Row 20, attended MCP verify-merge survey only. No deployment, no
// credentials, no profile or listener binding. The type and rejection graph
// remain candidates until the corresponding enrolled VE returns an actual verdict.
// https://docs.f5.com/cli/tmsh-reference/17.5.0/modules/apm/apm_policy_access-policy/
// https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_apm_policy_agent_ending-reject.html
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {lstatSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {stageProgram} from './extended106-trial.mjs';

const check=ok=>{if(!ok)throw Error('REQUEST_VALIDATION_UNCONFIRMED')};
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const version='17.5.1.6',build='0.0.25';
const profiles=['asm,ltm','apm,ltm'];
const agent='apm policy agent ending-reject /Common/qa_request_reject_ag { }\n';
const items='apm policy policy-item /Common/qa_request_reject { agents { /Common/qa_request_reject_ag { type ending-reject } } caption Reject item-type ending }\n'+
 'apm policy policy-item /Common/qa_request_start { caption Start rules { { caption fallback next-item /Common/qa_request_reject } } }\n';
const policy='apm policy access-policy /Common/qa_request { type per-rq-policy';
const graph=items+policy+' default-ending /Common/qa_request_reject items { /Common/qa_request_start { } /Common/qa_request_reject { } } start-item /Common/qa_request_start }\n';
const declarations=[
 ['request-type',policy+' }\n'],
 ['request-old-type',agent+graph.replace('type per-rq-policy','type per-request')],
 ['request-missing-agent',graph],
 ['request-reject',agent+graph]
];
const pins=['40fca7d3afa4f270a0b7e6fd4cc3ab0dc7d20d77c554c63d6c2b2281e9dcb598','70cb42457d7790316d39ec125d6525e5627a72be20d4c6680e633294734725ec'];
export function requestCases(){
 check(!arguments.length);
 return structuredClone(declarations);
}
export function requestScope(side){
 check(arguments.length===1&&['1','2'].includes(side));
 const modules=profiles[+side-1],pin=pins[+side-1];
 check(pin===hash(JSON.stringify(['107/request-survey',version,build,modules,requestCases()])));
 return pin;
}

const checks=String.raw`
request_profile(){
 tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
 tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}' &&
 tmsh -q list sys provision level | awk '
  /^sys provision / {if(inside||NF!=4||$4!="{"||seen[$3]++)exit 1; module=$3;inside=1;got=0;next}
  $1=="level" {if(!inside||NF!=2||got++)exit 1
   if($2=="nominal"){active[module]=1;n++}else if($2!="none")exit 1
   next}
  $1=="}" && NF==1 {if(!inside||!got)exit 1;inside=0;next}
  NF {exit 1}
  END{if(inside||n!=2||!active["apm"]||!active["ltm"])exit 1}'
}
request_baseline(){
 unchanged && request_profile &&
 tmsh -q -c 'cd /; list recursive' | LC_ALL=C awk '
  tolower($0) ~ /qa_request/ {collision=1}
  END{if(!NR||collision)exit 1}'
}
request_file() (
 set +x
 umask 077
 local f msg rc=0 code
 f=$(mktemp /var/tmp/studio.XXXXXXXX) || exit 91
 trap 'rm -f -- "$f"' EXIT
 trap 'exit 1' HUP INT TERM
 printf %s "$2" | base64 -d > "$f" || exit 92
 exact_file(){ [[ -f "$f" && ! -L "$f" && "$(digest < "$f")" = "$1" ]]; }
 exact_file "$1" && request_baseline && exact_file "$1" || exit 93
 msg=$(tmsh -q load sys config verify merge file "$f" 2>&1) || rc=$?
 exact_file "$1" || exit 94
 rm -f -- "$f" && [[ ! -e "$f" && ! -L "$f" ]] || exit 95
 trap - EXIT
 if [[ $rc = 0 && $msg =~ ^[[:space:]]*Validating[[:space:]]configuration[.][.][.][[:space:]]+"$f"[[:space:]]*$ ]];then
  echo ACCEPTED
 elif [[ $rc = 1 && ! $msg =~ [Ww][Aa][Rr][Nn][Ii][Nn][Gg] ]];then
  code=$(printf '%s\n' "$msg" | grep -Eo '[0-9a-fA-F]{8}:[0-9]{1,2}:')
  if [[ $code =~ ^01[0-9a-fA-F]{6}:3:$ ]] && printf '%s\n' "$msg" | grep -E '^01[0-9a-fA-F]{6}:3:[[:blank:]]*[^[:space:]]' >/dev/null;then
   printf 'REJECTED %.10s\n' "$code"
  else echo INCONCLUSIVE;fi
 else echo INCONCLUSIVE;fi
)
request_probe(){
 local permit verdict
 IFS= read -r -u 3 -t 45 permit && [[ "$permit" = "CHECK $1" ]] || exit 96
 request_baseline || exit 97
 verdict=$(request_file "$2" "$3") && request_baseline || exit 98
 printf '%s|%s|MERGE_ONLY\n' "$1" "$verdict"
}
`;

export function requestProgram(ref){
 const side=ref?.name==='F5BIGIP1'?'1':'2';
 check(arguments.length===1&&requestScope(side)&&ref?.name==='F5BIGIP'+side&&ref.modules===profiles[+side-1]&&
  !Object.hasOwn(ref,'disposableCopy')&&[ref.target,ref.boot,ref.saved,ref.running,ref.point,ref.config].every(digest));
 // Keep the pinned empty PTY probe, writer lock, readiness, boot, running
 // and saved-file checks. No policy text reaches the transaction adapter.
 const full=stageProgram(ref),offset=full.indexOf('\ndiscard(){');
 const start=full.slice(0,offset);
 check(offset>0&&start.includes('guard_submission && [[ $(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) = '+ref.saved)&&
  start.endsWith('&& unchanged || exit 80'));
 const calls=declarations.map(([id,body])=>'request_probe '+id+' '+hash(body)+' '+Buffer.from(body).toString('base64'));
 const local=side==='1'?checks.replace('!active["apm"]','!active["asm"]'):checks;
 check(local.includes(side==='1'?'!active["asm"]':'!active["apm"]'));
 const script=[start,local,...calls,'request_baseline && echo UNCHANGED'].join('\n');
 check(!/submit cli transaction(?! validate-only)|commit_priority|load sys config(?! verify merge file)|save sys config|probe_pair/.test(script));
 return script;
}

export function parseRequest(index,line){
 check(arguments.length===2&&Number.isInteger(index)&&index>=0&&index<declarations.length&&
  typeof line==='string'&&line.length<96);
 const [id,merge,mode,...extra]=line.split('|');
 check(id===declarations[index][0]&&!extra.length&&mode==='MERGE_ONLY'&&
  /^(ACCEPTED|REJECTED 01[0-9a-fA-F]{6}:3|INCONCLUSIVE)$/.test(merge));
 return {id,merge};
}

export async function requestSurvey(guest,confirm,ref){
 check(arguments.length===3&&process.platform==='linux'&&typeof confirm==='function'&&Array.isArray(guest));
 const [args,target]=structuredClone([guest,ref]);
 const host=args[8]?.slice(5),socket=args[4];
 check(isIPv4(host)&&hash(host)===target.target&&typeof socket==='string'&&
  same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host]));
 const st=lstatSync(socket);
 check(realpathSync(socket)===socket&&st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const program=requestProgram(target);
 const permit=async()=>{
  check(await confirm()===true&&same([args,target],[guest,ref]));
  const now=lstatSync(socket);
  check(now.dev===st.dev&&now.ino===st.ino&&realpathSync(socket)===socket&&now.isSocket()&&
   now.uid===st.uid&&(now.mode&0o077)===0);
 };
 await permit();
 const child=openGuest(args,program),closed=once(child,'close');
 const out=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const next=async()=>(await out.next()).value;
 const results=[];
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
   first.split(' ')[5]===target.running);
  for(const [id] of declarations){
   await permit();
   child.stdin.write('CHECK '+id+'\n');
   results.push(parseRequest(results.length,await next()));
  }
  child.stdin.end();
  check(await next()==='UNCHANGED'&&(await out.next()).done&&(await closed)[0]===0);
  await permit();
  return {result:'OBSERVED',status:'DISCARDED',version,build,modules:target.modules,scope:requestScope(target.name.slice(-1)),
   validationOnly:true,productionApproved:false,deploymentEnabled:false,rollbackVerified:false,
   trafficVerified:false,cleanup:true,checks:results};
 }finally{child.stdin.end();await closed}
}
