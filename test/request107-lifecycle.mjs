// A disconnected, reject-only per-request policy. No listener binding,
// traffic, session evidence or production adapter. Unexpected APM defaults
// invalidate ownership until a real readback supports a narrower rule.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {requestCases,requestScope} from './request107.mjs';

const check=ok=>{if(!ok)throw Error('REQUEST_LIFECYCLE_SCOPE')};
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const receipt='07054fe95cd15814aa0c803f6ad1da97cebb0667e6159414fc36ddeabeeaab13';
const object='apm policy access-policy /Common/qa_request';
const remove=['delete '+object,'delete apm policy policy-item /Common/qa_request_start',
 'delete apm policy policy-item /Common/qa_request_reject','delete apm policy agent ending-reject /Common/qa_request_reject_ag'].join('\n');

function declarations(){
 const raw=read('../evidence/request-107-merge.json');
 check(hash(raw)===receipt);
 const {version,trials}=JSON.parse(raw);
 check(version==='1.07'&&trials.length===2&&trials[0].grant!==trials[1].grant);
 const cases=requestCases();
 for(const [i,t] of trials.entries()){
  const r=t.result;
  check(t.slot===i+1&&t.grantClosed&&t.baselineMatched&&t.managementRestored&&
   r.status==='DISCARDED'&&r.result==='OBSERVED'&&r.validationOnly&&r.scope===requestScope(String(i+1))&&
   r.version==='17.5.1.6'&&r.build==='0.0.25'&&r.modules===['asm,ltm','apm,ltm'][i]&&r.cleanup&&
   r.deploymentEnabled===false&&r.productionApproved===false&&r.rollbackVerified===false&&
   same(r.checks,cases.map(([id],j)=>({id,merge:['ACCEPTED','INCONCLUSIVE','REJECTED 01020036:3','ACCEPTED'][j]}))));
 }
 const missing=cases[2][1],create=cases[3][1];
 check(hash(create)==='cc6dccd158eee67f0b46c7f0a15f9aae91b0d7c19b24bc9dca8e352724e1a5e8'&&
  hash(missing)==='dea4f4a565fcf51444897cce538dd70cc37d0bbf3af5207a2748aa68486dc1ad');
 return {create,missing};
}

export function requestLifecycleFixture(){
 check(!arguments.length);
 return {create:declarations().create,remove,object,combined:'MERGE_ONLY',inventory:requestInventory()};
}
export function requestLifecycleScope(){
 check(!arguments.length);
 const {create,missing}=declarations();
 return hash(JSON.stringify(['107/request-lifecycle','apm,ltm',receipt,create,missing,remove,hash(requestInventory()),
  ...['request107-lifecycle.mjs','detached107-lifecycle.mjs','detached107-lifecycle.sh','file107-merge.sh',
   '../lib/live-guard.sh','../lib/live-verify.mjs','../lib/validation-probe107.mjs','../lib/plan-runtime.mjs',
   '../offline/src/probe.sh','../offline/src/transport-probe.sh','../offline/src/interactive.sh'].map(file=>hash(read(file)))]));
}

const projector=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
view,mode=sys.argv[1:]
need(view in ("local","root","namespace") and mode in ("empty","retained"))
stream=getattr(sys.stdin,"buffer",sys.stdin)
def paths(name):
 return (name,) if view=="local" else (b"Common/"+name,b"/Common/"+name)
policy=b"qa_request"
start=b"qa_request_start"
reject=b"qa_request_reject"
agent=b"qa_request_reject_ag"
kinds={policy:b"apm policy access-policy",start:b"apm policy policy-item",reject:b"apm policy policy-item",agent:b"apm policy agent ending-reject"}
# The set and the policy share a name, but have different object types.
# Only the full recursive read includes these six generated objects.
custom=b"apm policy customization-group"
group_set=b"apm policy customization-group-set"
groups={policy+b"_"+s:s.replace(b"_",b"-") for s in
 (b"eps",b"errormap",b"framework_installation",b"general_ui",b"logout")}
required=set((kind,name) for name,kind in kinds.items())
if view=="root":
 required.add((group_set,policy))
 required.update((custom,name) for name in groups)
targets={kind+b" "+path:(kind,name) for kind,name in required for path in paths(name)}
def generated(kind,name,block):
 values=block.split()
 need(values[:1]==[b"{"] and values[-1:]==[b"}"])
 values=values[1:-1]
 if kind==group_set:
  lang=b"accept-languages"
  need(values.count(lang)==1)
  pos=values.index(lang)
  need(values[pos:pos+4]==[lang,b"{",b"en",b"}"])
  del values[pos:pos+4]
 need(len(values)%2==0 and not any(b"{" in v or b"}" in v for v in values))
 def take(field):
  need(values.count(field)==1 and values.index(field)%2==0)
  index=values.index(field)
  need(index+1<len(values))
  value=values[index+1]
  del values[index:index+2]
  return value
 if kind==custom:
  need(take(b"source")==b"Common/standard" and take(b"type")==groups[name])
  need(take(b"mode")==b"33188" and take(b"revision")==b"1")
  need(re.match(br"^[0-9]{1,12}\Z",take(b"size")))
  need(re.match(br"^SHA1:[0-9]{2}:[0-9a-fA-F]{40}\Z",take(b"checksum")))
  for key in (b"create-time",b"last-update-time"):
   need(re.match(br"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01]):([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\Z",take(key)))
  for key in (b"created-by",b"updated-by"):
   need(hashlib.sha256(take(key)).hexdigest()=="4813494d137e1631bba301d5acab6e7bb7aa74ce1185d456565ef51d737677b2")
 else:
  need(kind==group_set and take(b"access-policy")==b"Common/"+policy)
  need(take(b"default-language")==b"en" and take(b"cache-generation")==b"1")
  need(re.match(br"^[a-fA-F0-9]{32}\Z",take(b"customization-key")))
  for ref,role in groups.items():
   field=b"customization-group" if role==b"logout" else role+b"-group"
   need(take(field)==b"Common/"+ref)
 need(not values)
def parse(target,block):
 kind,name=target
 if kind in (custom,group_set):
  generated(kind,name,block)
  return
 data=block.split()
 need(data[0]==b"{" and data[-1]==b"}")
 words=data[1:-1]
 def ref(token,want): return token in paths(want)
 def group(field,pattern):
  need(words.count(field)==1)
  pos=words.index(field)
  values=words[pos+1:pos+len(pattern)+1]
  need(len(values)==len(pattern))
  for val,expected in zip(values,pattern):
   need(ref(val,expected) if expected in kinds else val==expected)
  del words[pos:pos+len(pattern)+1]
 if name==policy:
  group(b"type",[b"per-rq-policy"])
  group(b"per-req-policy-properties",[b"{",policy,b"{",b"}",b"}"])
  group(b"start-item",[start])
  group(b"default-ending",[reject])
  need(len(words)==9 and words[0:2]==[b"items",b"{"])
  first,second=(start,reject) if ref(words[2],start) else (reject,start)
  group(b"items",[b"{",first,b"{",b"}",second,b"{",b"}",b"}"])
 elif name==start:
  group(b"rules",[b"{",b"{",b"caption",b"fallback",b"next-item",reject,b"}",b"}"])
  group(b"caption",[b"Start"])
 elif name==reject:
  group(b"caption",[b"Reject"])
  group(b"item-type",[b"ending"])
  group(b"agents",[b"{",agent,b"{",b"type",b"ending-reject",b"}",b"}"])
 else: need(name==agent)
 need(not words)
size=lines=depth=0
full=hashlib.sha256()
rest=hashlib.sha256()
selected=hashlib.sha256()
seen=set()
keys=set()
quoted=False
tokens=re.compile(br"\x5c.|[\x22{}]")
while True:
 line=stream.readline(65537)
 if not line: break
 full.update(line)
 size+=len(line)
 lines+=1
 need(size<=33554432 and lines<=500000 and len(line)<=65536 and line.endswith(b"\n"))
 need(not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 if not depth:
  match=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(match and len(line)<=2048 and not quoted)
  key=match.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  if view!="root": need(any(key.startswith(k+b" ") for k in kinds.values()))
  target=targets.get(key)
  if target:
   need(mode=="retained" and target not in seen)
   seen.add(target)
   block=line[len(key)+1:]
  if not match.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  if target: block+=line
  depth=0
 else:
  if not quoted and depth==1: need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
  if target:
   need(len(block)+len(line)<4096 and line.startswith(b"    "))
   if target[0] not in (custom,group_set): need(re.match(br"^    [A-Za-z0-9_./{} -]+\n\Z",line))
   block+=line
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    need(0<depth<=128)
 if target:
  selected.update(line)
  if not depth: parse(target,block)
 else:
  need(b"qa_request" not in line.lower())
  rest.update(line)
need(not quoted and not depth)
need(view!="root" or len(keys)>len(seen))
need(seen==(required if mode=="retained" else set()))
sys.stdout.write(rest.hexdigest()+" "+selected.hexdigest()+" "+full.hexdigest())
`;

export function requestInventory(){
 check(!arguments.length&&!projector.includes("'"));
 return String.raw`levels(){
 tmsh -q list sys provision level | awk '
  BEGIN{n=split("afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb",ids," ");for(i=1;i<=n;i++)required[ids[i]]=1}
  /^sys provision / {if(inside||NF!=4||$4!="{"||!required[$3]||seen[$3]++)exit 1; module=$3;inside=1;got=0;next}
  $1=="level" {if(!inside||NF!=2||got++||$2!=((module=="apm"||module=="ltm")?"nominal":"none"))exit 1; next}
  $1=="}" && NF==1 {if(!inside||!got)exit 1;inside=0;next}
  NF {exit 1}
  END{if(inside)exit 1;for(i in required)if(!seen[i])exit 1}'
}
request_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 2 && "$object" = 'apm policy access-policy /Common/qa_request' && "$running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query
 case "$1" in
  local) query='cd /Common; list apm policy access-policy; list apm policy policy-item; list apm policy agent ending-reject' ;;
  namespace) query='cd /; list apm policy access-policy recursive; list apm policy policy-item recursive; list apm policy agent ending-reject recursive' ;;
  root) query='cd /; list recursive' ;;
  *) return 1 ;;
 esac
 timeout -k 1 30 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c '${projector}' "$1" "$2" 2>/dev/null
)
request_initial=
request_held=
request_scan(){
 local view pair prior projected full others= mine=
 for view in local namespace root;do
  pair=$(request_projection "$view" "$1") && [[ $pair =~ ^[a-f0-9]{64}\ [a-f0-9]{64}\ [a-f0-9]{64}$ ]] || return 1
  read -r prior projected full <<< "$pair" || return 1
  if [[ $view = root ]];then
   [[ "$prior" = "$running" && "$expected" = "17.5.1.6 0.0.25 nominal Standalone $full "* ]] || return 1
  fi
  others+=$prior
  mine+=$projected
 done
 if [[ $1 = empty ]];then
  if [[ -z $request_initial ]];then request_initial=$others;fi
  [[ $others = "$request_initial" ]]
 else
  [[ -n $request_initial && $others = "$request_initial" ]] || return 1
  if [[ -z $request_held ]];then request_held=$mine;fi
  [[ $mine = "$request_held" ]]
 fi
}
empty_objects(){ [[ $# == 0 ]] && request_scan empty; }
retained_object(){ [[ $# == 0 ]] && request_scan retained; }
owned(){ [[ $# == 0 && -n $request_initial && -n $request_held ]]; }`;
}

const negative=String.raw`# Verify all four absence controls before the first write. The fourth
# member is removed last, after both policy items have been removed.
for control in 1 2 3;do
 missing=$(interactive_check "@INVERSE_CONTROL@") &&
  [[ $missing =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] && baseline || exit 82
 echo "MISSING_$control $missing" || exit 83
done
missing_agent() (
 local file message code rc=0
 umask 077
 file=$(mktemp /var/tmp/studio.XXXXXXXX) || exit 1
 trap 'rm -f -- "$file"' EXIT
 trap 'exit 1' HUP INT TERM
 printf %s '@MISSING_BYTES@' | base64 -d > "$file" || exit 1
 exact_missing(){ [[ -f "$file" && ! -L "$file" && "$(digest < "$file")" = '@MISSING_DIGEST@' ]]; }
 baseline && exact_missing || exit 1
 message=$(tmsh -q load sys config verify merge file "$file" 2>&1) || rc=$?
 exact_missing && [[ $rc == 1 && ! $message =~ [Ww][Aa][Rr][Nn][Ii][Nn][Gg] ]] || exit 1
 code=$(printf '%s\n' "$message" | grep -Eo '[0-9a-fA-F]{8}:[0-9]{1,2}:') &&
  [[ $code = '01020036:3:' ]] &&
  printf '%s\n' "$message" | grep -E '^01020036:3:[[:blank:]]*[^[:space:]]' >/dev/null || exit 1
 rm -f -- "$file" && [[ ! -e "$file" && ! -L "$file" ]] || exit 1
 trap - EXIT
)
missing_agent && baseline || exit 84
echo 'MISSING_AGENT REJECTED 01020036:3' || exit 84`;

export function requestGuest(script){
 check(arguments.length===1&&typeof script==='string');
 const {missing}=declarations();
 const update=(from,to)=>{
  check(script.split(from).length===2);
  script=script.replace(from,()=>to);
 };
 update('[[ ($# == 1 && -z $next_create && -z $next_remove) ||\n    ($# == 2 && -n $next_create && -n $next_remove && -n $2) ]]',
  '[[ -z $next_create && ( ( $phase = CREATE && $# == 1 ) || ( $phase = DELETE && $# == 4 ) ) ]]');
 update('[[ "$1" = "$remove" && "${2:-}" = "$next_remove" ]]',
  '[[ "$1" = "$remove" && "$2" = "$next_remove" && "$3" = "$third_remove" && "$4" = "$last_remove" ]]');
 update("trap 'rm -f -- \"$file\"' EXIT","trap 'rm -f -- \"$file\"' EXIT\n trap 'exit 1' HUP INT TERM");
 update('[[ $message != *Warning* && $message != *Error* && $message != *failed* ]]',
  '[[ -z "$message" || $message =~ ^[[:space:]]*Loading[[:space:]]configuration[.][.][.][[:space:]]+"$file"[[:space:]]*$ ]]');
 update('[[ ! -e "$file" ]]','[[ ! -e "$file" && ! -L "$file" ]]');
 update('inverse=("$remove")',[
  'inverse=("$remove" "$next_remove" "$third_remove" "$last_remove")',
  negative.replace('@INVERSE_CONTROL@','${inverse[control]}')
   .replace('@MISSING_BYTES@',Buffer.from(missing).toString('base64'))
   .replace('@MISSING_DIGEST@',hash(missing))
 ].join('\n'));
 return script;
}
