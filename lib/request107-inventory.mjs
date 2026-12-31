// Controller projection for the detached four-object reject graph. Root
// must additionally account for all six MCPD-generated customization
// objects. The test guard is shared byte-for-byte and compared in CI.
import {createHash} from 'node:crypto';
const check=ok=>{if(!ok)throw Error('REQUEST107_SCOPE')};
const hash=s=>createHash('sha256').update(s).digest('hex');
export const request107=Object.freeze({
 object:'apm policy access-policy /Common/qa_request',
 create:"apm policy agent ending-reject /Common/qa_request_reject_ag { }\napm policy policy-item /Common/qa_request_reject { agents { /Common/qa_request_reject_ag { type ending-reject } } caption Reject item-type ending }\napm policy policy-item /Common/qa_request_start { caption Start rules { { caption fallback next-item /Common/qa_request_reject } } }\napm policy access-policy /Common/qa_request { type per-rq-policy default-ending /Common/qa_request_reject items { /Common/qa_request_start { } /Common/qa_request_reject { } } start-item /Common/qa_request_start }\n",
 remove:"delete apm policy access-policy /Common/qa_request\ndelete apm policy policy-item /Common/qa_request_start\ndelete apm policy policy-item /Common/qa_request_reject\ndelete apm policy agent ending-reject /Common/qa_request_reject_ag",
 missing:"apm policy policy-item /Common/qa_request_reject { agents { /Common/qa_request_reject_ag { type ending-reject } } caption Reject item-type ending }\napm policy policy-item /Common/qa_request_start { caption Start rules { { caption fallback next-item /Common/qa_request_reject } } }\napm policy access-policy /Common/qa_request { type per-rq-policy default-ending /Common/qa_request_reject items { /Common/qa_request_start { } /Common/qa_request_reject { } } start-item /Common/qa_request_start }\n"
});
check(hash(request107.create)==='cc6dccd158eee67f0b46c7f0a15f9aae91b0d7c19b24bc9dca8e352724e1a5e8'&&
 hash(request107.remove)==='2ebf3f59d6324923ae5552432c209fea8e55f7998e2b9ec2ee292fad2656bef4'&&
 hash(request107.missing)==='dea4f4a565fcf51444897cce538dd70cc37d0bbf3af5207a2748aa68486dc1ad');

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


// The controller reopens a fresh shell on rollback, so do not rely on
// shell-local baselines. Rebuild the same three stripped inventories and
// match the exact raw root to the journal snapshot, including metadata.
export function requestPlanInventory(){
 check(!arguments.length);
 const source=requestInventory().split('\nrequest_initial=');
 check(source.length===2);
 return source[0]+String.raw`
request_other() (
 set +x
 set -o pipefail
 local ref view pair prior projected full others= mode
 [[ $# = 2 ]] && levels && file107_peers "$2" || exit 1
 case "$1" in
  original) mode=empty;ref=$first;[[ $action = inspect ]] || ref=$original ;;
  changed) mode=retained;ref=$changed ;;
  *) exit 1 ;;
 esac
 [[ "$ref" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 1
 for view in local namespace root;do
  pair=$(request_projection "$view" "$mode") && [[ $pair =~ ^[a-f0-9]{64}\ [a-f0-9]{64}\ [a-f0-9]{64}$ ]] || exit 1
  read -r prior projected full <<< "$pair" || exit 1
  if [[ $view = root ]];then
   [[ "$prior" = "$running" && "$ref" = "17.5.1.6 0.0.25 nominal Standalone $full "* ]] || exit 1
  fi
  others+=$prior
 done
 file107_peers "$2" && printf %s "$others" | digest
)
request_submit_guard(){
 [[ $# = 4 && $phase = changed && "$expected" = "$changed" &&
    "$1" = 'delete apm policy access-policy /Common/qa_request' &&
    "$2" = 'delete apm policy policy-item /Common/qa_request_start' &&
    "$3" = 'delete apm policy policy-item /Common/qa_request_reject' &&
    "$4" = 'delete apm policy agent ending-reject /Common/qa_request_reject_ag' ]] &&
 guard_submission && check_scoped_phase changed && guard_submission
}`;
}
