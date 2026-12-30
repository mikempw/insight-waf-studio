// Attended lab checks only. The caller captures the raw recursive digest
// after provisioning the service and return-only iRule, before attachment.
// Call attach_baseline in the same shell, without a pipe or subshell. After
// the edit call attach_retained, then attach_baseline again after removal.
// Keep attach_running unchanged across all three calls.
import {rule107} from './rule107-inventory.mjs';

const projector=String.raw`
import datetime,hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
view,phase,baseline,original=sys.argv[1:]
full=view=="root"
need(view in ("root","rule","vip") and phase in ("baseline","retained"))
need(original!="fresh" or phase=="baseline")
stream=getattr(sys.stdin,"buffer",sys.stdin)
cap=33554432 if full else 16384
size=lines=0
def read():
 global size,lines
 line=stream.readline(65537)
 if line:
  size+=len(line)
  lines+=1
  need(size<=cap and lines<=500000 and len(line)<=65536 and line.endswith(b"\n"))
  need(not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 return line
def digest(data):
 return hashlib.sha256(data).hexdigest()
def names(name):
 return (b"Common/"+name,b"/Common/"+name) if full else (name,)
def headers(kind,name):
 return tuple(kind+b" "+n+b" {\n" for n in names(name))
def stamp(data):
 text=str(data.decode("ascii"))
 need(re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2}\Z",text))
 datetime.datetime.strptime(text,"%Y-%m-%d:%H:%M:%S")
 return text
def rule_body():
 data=b""
 while True:
  line=read()
  need(line and len(data)+len(line)<=1024)
  data+=line
  if data.count(b"}")>=2: break
 need(re.match(br"^[ \t\n]*when[ \t]+HTTP_REQUEST[ \t]+\{[ \t\n]*return[ \t\n]*\}[ \t\n]*\}\n\Z",data))
 return data
def vip_body():
 # Preserve the exact field bytes for reconstructing the original digest.
 # Normalize only Common path prefixes when comparing local vs root views.
 fields=[]
 seen=set()
 while True:
  line=read()
  need(line and re.match(br"^[a-zA-Z0-9_./:{} -]+\n\Z",line))
  if line==b"}\n": break
  if line.startswith(b"        ") or line==b"    }\n":
   need(fields)
   fields[-1]+=line
  else:
   need(re.match(br"^    [a-z][a-z-]*(?: .+)?\n\Z",line))
   fields.append(line)
  need(len(fields)<=32 and len(fields[-1])<=1024)
 compare=[]
 before=[]
 modified="none"
 for field in fields:
  parts=field.split()
  key=parts[0]
  value=parts[1:]
  need(key not in seen)
  seen.add(key)
  if key in (b"creation-time",b"last-modified-time"):
   need(len(value)==1 and field==b"    "+key+b" "+value[0]+b"\n")
   when=stamp(value[0])
   if key==b"last-modified-time": modified=when
  elif key==b"vs-index": need(len(value)==1 and re.match(br"^[0-9]{1,10}\Z",value[0]))
  elif key==b"destination":
   need(len(value)==1 and value[0] in names(b"198.18.77.3:http")+names(b"198.18.77.3:80"))
  elif key==b"ip-protocol": need(value==[b"tcp"])
  elif key==b"mask": need(value==[b"255.255.255.255"])
  elif key==b"pool": need(len(value)==1 and value[0] in names(b"qa_origin"))
  elif key==b"profiles":
   need(len(value)==8 and value[0]==b"{" and value[7]==b"}")
   need(value[2:4]==value[5:7]==[b"{",b"}"])
   need(any(a in names(b"http") and b in names(b"tcp") for a,b in [(value[1],value[4]),(value[4],value[1])]))
  elif key==b"rules":
   need(phase=="retained" and len(value)==3 and value[0]==b"{" and value[1] in names(b"qa_rule") and value[2]==b"}")
   need(field in (b"    rules {\n        "+value[1]+b"\n    }\n",b"    rules { "+value[1]+b" }\n"))
  elif key==b"serverssl-use-sni": need(value==[b"disabled"])
  elif key==b"source": need(value==[b"198.18.77.0/29"])
  elif key==b"source-address-translation": need(value==[b"{",b"type",b"automap",b"}"])
  elif key==b"vlans": need(len(value)==3 and value[0]==b"{" and value[1] in names(b"qa_client") and value[2]==b"}")
  elif key in (b"vlans-enabled",b"enabled"): need(not value)
  elif key in (b"translate-address",b"translate-port"): need(value==[b"enabled"])
  else: need(False)
  compare.append(field.replace(b" /Common/",b" ").replace(b" Common/",b" "))
  if key==b"rules": continue
  if key==b"last-modified-time" and original!="fresh":
   need(original!="none")
   field=b"    last-modified-time "+original.encode("ascii")+b"\n"
  before.append(field)
 need(set(b"destination ip-protocol pool profiles source source-address-translation vlans vlans-enabled".split())<=seen)
 need((phase=="retained")==(b"rules" in seen))
 need(original=="fresh" or (modified=="none")==(original=="none"))
 return digest(b"".join(compare)),b"".join(before)+b"}\n",modified
rule=vip=None
pool=False
rest=hashlib.sha256()
depth=0
quoted=False
keys=set()
tokens=re.compile(br"\x5c.|[\x22{}]")
while True:
 line=read()
 if not line: break
 if depth==0 and line in headers(b"ltm rule",b"qa_rule"):
  need(view!="vip" and rule is None and not quoted)
  data=rule_body()
  rule=digest(data)
  rest.update(line+data)
  continue
 if depth==0 and line in headers(b"ltm virtual",b"qa_vip"):
  need(view!="rule" and vip is None and not quoted)
  vip,body,modified=vip_body()
  rest.update(line+body)
  continue
 need(full and b"qa_rule" not in line.lower() and b"qa_vip" not in line.lower())
 rest.update(line)
 if depth==0:
  match=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(match and len(line)<=2048 and not quoted)
  name=match.group(1)
  need(name.count(b"\x22")%2==0 and name not in keys and len(keys)<100000)
  keys.add(name)
  if line in headers(b"ltm pool",b"qa_origin"):
   need(not pool)
   pool=True
  if not match.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  depth=0
 else:
  if not quoted and depth==1: need(line.startswith((b" ",b"\t")) or name.startswith(b"ltm rule "))
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    need(0<depth<=64)
need(depth==0 and not quoted)
if full:
 need(rule and vip and pool and rest.hexdigest()==baseline)
 sys.stdout.write(rule+" "+vip+" "+modified)
elif view=="rule":
 need(rule)
 sys.stdout.write(rule)
else:
 need(vip)
 sys.stdout.write(vip)
`;

export function attachmentInventory(){
 if(arguments.length||projector.includes("'")||
  rule107.merge!=='ltm rule /Common/qa_rule {\n    when HTTP_REQUEST { return }\n}\n')throw Error('ATTACHMENT_107_SCOPE');
 return `attach_anchor=
attach_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 3 && "$attach_running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query
 case "$1" in
  rule) query='cd /Common; list ltm rule qa_rule' ;;
  vip) query='cd /Common; list ltm virtual qa_vip' ;;
  root) query='cd /; list recursive' ;;
  *) return 1 ;;
 esac
 timeout -k 1 30 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c '${projector}' "$1" "$2" "$attach_running" "$3" 2>/dev/null
)
attach_check(){
 local prior=fresh rule_hash vip_hash current observed
 [[ $# == 1 && "\${attach_running:-}" =~ ^[a-f0-9]{64}$ ]] || return 1
 if [[ -n "$attach_anchor" ]];then
  [[ "$attach_anchor" == "$attach_running:"* ]] || return 1
  prior=\${attach_anchor#*:}
 elif [[ $1 != baseline ]];then return 1
 fi
 rule_hash=$(attach_projection rule "$1" "$prior") &&
 vip_hash=$(attach_projection vip "$1" "$prior") &&
 observed=$(attach_projection root "$1" "$prior") || return 1
 current=\${observed##* }
 [[ "$rule_hash" =~ ^[a-f0-9]{64}$ && "$vip_hash" =~ ^[a-f0-9]{64}$ &&
    "$observed" = "$rule_hash $vip_hash $current" ]] || return 1
 if [[ -z "$attach_anchor" ]];then attach_anchor="$attach_running:$current";fi
}
attach_baseline(){ [[ $# == 0 ]] && attach_check baseline; }
attach_retained(){ [[ $# == 0 ]] && attach_check retained; }`;
}

// The controller also carries a scoped LTM digest. Reuse the exact parser
// on that listing, matching the current listener in all three views. Only
// this listener's rules field and original timestamp are reconstructed.
export function attachmentPlanInventory(){
 if(arguments.length)throw Error('ATTACHMENT_107_SCOPE');
 let script=attachmentInventory();
 for(const [from,to] of [
  ['full=view=="root"','full=view in ("root","ltm")'],
  ['view in ("root","rule","vip")','view in ("root","ltm","rule","vip")'],
  ['if full:\n need(rule and vip','if view=="ltm":\n need(vip and pool and not rule)\n sys.stdout.write(vip+" "+rest.hexdigest())\nelif full:\n need(rule and vip'],
  ['  root) query=',"  ltm) query='cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive' ;;\n  root) query="],
  [' if [[ -z "$attach_anchor" ]];then attach_anchor=', ' attach_vip_hash=$vip_hash\n if [[ -z "$attach_anchor" ]];then attach_anchor=']
 ]){
  if(script.split(from).length!==2)throw Error('ATTACHMENT_107_GUARD');
  script=script.replace(from,()=>to);
 }
 return script+`
attach_start(){
 local baseline=\${original:-$first} rest
 [[ $format = 2 && $baseline == '17.5.1.6 0.0.25 nominal Standalone '* ]] || return 1
 read -r attach_running rest <<< "\${baseline#*Standalone }"
 [[ "$attach_running" =~ ^[a-f0-9]{64}$ ]] || return 1
 if [[ $action = inspect ]];then
  attach_baseline || return 1
  attach_stamp=\${attach_anchor#*:}
 else
  [[ $action = review || $action = deploy || $action = rollback ]] &&
  [[ \${#forward[@]} = 1 && \${#reverse[@]} = 1 &&
     "\${forward[0]}" = "modify ltm virtual /Common/qa_vip rules { /Common/qa_rule }" &&
     "\${reverse[0]}" = "modify ltm virtual /Common/qa_vip rules none" ]] || return 1
  attach_anchor="$attach_running:$attach_stamp"
 fi
 [[ $attach_stamp = none || $attach_stamp =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2}$ ]]
}
attach_ltm(){
 local result
 result=$(attach_projection ltm "$attach_view" "$attach_stamp") &&
 [[ $result == "$attach_vip_hash "* && \${result#* } =~ ^[a-f0-9]{64}$ ]] || return 1
 printf '%s' "\${result#* }"
}
attach_other(){
 local attach_view attach_vip_hash profile
 [[ $# = 2 && "$attach_anchor" = "$attach_running:$attach_stamp" ]] || return 1
 case "$1" in
  original) attach_view=baseline; attach_baseline || return 1 ;;
  changed) attach_view=retained; attach_retained || return 1 ;;
  *) return 1 ;;
 esac
 profile=$(paired_environment) && [[ $profile = asm,ltm || $profile = apm,ltm ]] &&
 file107_peers "$2" && printf '%s %s' "$attach_running" "$profile" | digest
}
`;
}
