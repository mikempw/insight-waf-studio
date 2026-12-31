// Single wizard proposal. The VLAN is an attended fixture only.
const object='gtm listener /Common/studio_dns_udp';
const change='create '+object+' address 192.0.2.53 port 53 ip-protocol udp profiles add { /Common/dns { } /Common/udp { } } vlans add { /Common/studio_client } vlans-enabled';
export const udp107=Object.freeze({object,change,undo:'delete '+object,
 vlan:'create net vlan /Common/studio_client',unvlan:'delete net vlan /Common/studio_client'});

// Validate the entire owned stanza. Preserve every unrelated byte, including
// GTM headers and whitespace. An unmeasured generated object blocks the test.
const projection=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
view,mode,original=sys.argv[1:]
need(view in ("root","local","saved") and mode in ("empty","owned"))
need(re.match(r"^[a-f0-9]{64}\Z",original))
stream=getattr(sys.stdin,"buffer",sys.stdin)
def paths(name):
 if view=="local": return (name,)
 return (b"Common/"+name,b"/Common/"+name)
def listener(block,virtual):
 words=block.split()
 def pop():
  need(words)
  return words.pop(0)
 fields=set()
 while words:
  key=pop()
  need(key not in fields)
  fields.add(key)
  if key==b"destination" and virtual: need(pop() in paths(b"192.0.2.53:domain")+paths(b"192.0.2.53:53"))
  elif key==b"source" and virtual: need(pop() in (b"0.0.0.0/0",b"0.0.0.0%0/0"))
  elif key==b"serverssl-use-sni" and virtual: need(pop()==b"disabled")
  elif key==b"address" and not virtual: need(pop() in (b"192.0.2.53",b"192.0.2.53%0"))
  elif key==b"ip-protocol": need(pop()==b"udp")
  elif key==b"port" and not virtual: need(pop() in (b"domain",b"53"))
  elif key==b"profiles":
   need(pop()==b"{")
   profiles=set()
   for _ in range(2):
    name=pop()
    need(name in paths(b"dns")+paths(b"udp") and pop()==b"{" and pop()==b"}")
    profiles.add(name.split(b"/")[-1])
   need(pop()==b"}" and profiles=={b"dns",b"udp"})
  elif key==b"vlans":
   need(pop()==b"{" and pop() in paths(b"studio_client") and pop()==b"}")
  elif key in (b"translate-address",b"translate-port"): need(pop()==b"disabled")
  elif key in (b"enabled",b"vlans-enabled"): pass
  elif key==b"mask": need(pop()==b"255.255.255.255")
  elif key in (b"creation-time",b"last-modified-time"): need(re.match(br"^[0-9:-]{1,32}\Z",pop()))
  elif key==b"vs-index": need(re.match(br"^[0-9]{1,10}\Z",pop()))
  else: need(False)
 need(set(b"ip-protocol profiles vlans vlans-enabled translate-address translate-port".split())<=fields)
 if virtual:
  need(set(b"destination source mask serverssl-use-sni vs-index creation-time last-modified-time".split())<=fields)
 else: need(set(b"address port".split())<=fields)
rest=hashlib.sha256()
size=lines=depth=0
seen=quoted=owned=generated=virtual=False
keys=set()
tokens=re.compile(br"\x5c.|[\x22{}]")
while True:
 line=stream.readline(65537)
 if not line: break
 size+=len(line)
 lines+=1
 need(size<=33554432 and lines<=500000 and len(line)<=65536 and line.endswith(b"\n"))
 need(not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 if not depth:
  if view=="saved" and (line==b"\n" or lines==1 and line.startswith(b"#TMSH-VERSION: ")):
   rest.update(line)
   continue
  match=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(match and len(line)<=2048 and not quoted)
  key=match.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  virtual=key.startswith(b"ltm virtual ")
  owned=virtual or key.startswith(b"gtm listener ")
  if owned:
   need(mode=="owned" and not match.group(2))
   if virtual:
    need(view=="root" and not generated and key in [b"ltm virtual "+p for p in paths(b"studio_dns_udp")])
    generated=True
   else:
    need(not seen and key in [b"gtm listener "+p for p in paths(b"studio_dns_udp")])
    seen=True
   block=b""
  if not match.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  if owned: listener(block,virtual)
  depth=0
 else:
  if not quoted and depth==1: need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
  if owned:
   need(len(block)+len(line)<8192 and re.match(br"^    [A-Za-z0-9_.:/{} %\-]+\n\Z",line))
   block+=line
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    need(0<depth<=128)
 if not owned:
  need(view!="local" and not re.search(br"studio_dns_udp|192\.0\.2\.53",line,re.I))
  rest.update(line)
need(not quoted and not depth and seen==(mode=="owned"))
if view=="root": need(generated==seen and len(keys)>2*int(seen))
if view!="local": need(rest.hexdigest()==original)
`;

export function udpInventory107(){
 if(arguments.length||projection.includes("'"))throw Error('UDP_INVENTORY_SCOPE');
 return `udp_gtm(){
 [[ -f /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]] &&
  digest </config/bigip_gtm.conf
}
udp_address() (
 set -o pipefail
 [[ $# = 1 && ( "$1" = empty || "$1" = owned ) ]] || return 1
 timeout -k 1 15 tmsh -q -c 'cd /; list ltm virtual-address recursive' </dev/null 2>&1 |
  LC_ALL=C awk -v mode="$1" '
  {for(i=1;i<=NF;i++)s=s " " $i}
  END{if(mode=="empty")exit NR!=0
   exit s!=" ltm virtual-address Common/192.0.2.53 { address 192.0.2.53 inherited-traffic-group true mask 255.255.255.255 traffic-group Common/traffic-group-1 }"}'
)
udp_vlan(){
 timeout -k 1 15 tmsh -q -c 'cd /; list net vlan recursive' </dev/null 2>&1 |
  LC_ALL=C awk '
   NR==1 && /^net vlan \\/?Common\\/studio_client \\{$/ {inside=1; next}
   !inside {bad=1;next}
   /^    tag [1-9][0-9]*$/ && $2<=4094 {tag++;next}
   /^    if-index [0-9]+$/ {idx++;next}
   /^    dag-adjustment none$/ {dag++;next}
   /^    fwd-mode l3$/ {l3++;next}
   /^    interfaces (none|\\{ \\})$/ {ports++;next}
   /^}$/ {inside=0;closed++;next}
   {bad=1}
   END{exit bad||inside||closed!=1||tag!=1||idx>1||dag>1||l3>1||ports>1}'
}
udp_read() (
 set -o pipefail
 set +x
 unset LC_ALL
 ulimit -c 0 || return 1
 [[ $# = 3 && $3 =~ ^[0-9a-f]{64}$ ]] || return 1
 local query
 case "$1" in
  local) query='cd /Common; list gtm listener' ;;
  root) query='cd /; list recursive' ;;
  saved) query= ;;
  *) return 1 ;;
 esac
 udp_project(){ /usr/bin/python -E -S -B -c '${projection}' "$@" 2>/dev/null; }
 if [[ "$1" = saved ]];then
  [[ -f /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]] &&
   udp_project "$@" </config/bigip_gtm.conf
 else
  timeout -k 1 30 tmsh -q -c "$query" </dev/null 2>&1 | udp_project "$@"
 fi
)`;
}

export function udpPlanInventory(){
 if(arguments.length)throw Error('UDP_INVENTORY_SCOPE');
 return `
udp_isolated(){
 local other profile
 for profile in udp dns;do
  timeout -k 1 15 tmsh -q -c "cd /Common; list ltm profile $profile $profile" </dev/null 2>&1 |
   LC_ALL=C awk -v p="$profile" 'NR==1&&$1=="ltm"&&$2=="profile"&&$3==p&&$4==p&&$5=="{"{found=1} END{exit !found}' || return 1
 done
 udp_vlan &&
 other=$(timeout -k 1 15 tmsh -q -c 'cd /; list net self recursive; list ltm node recursive; list ltm pool recursive' </dev/null 2>&1) && [[ -z "$other" ]] &&
 other=$(timeout -k 1 15 tmsh -q -c 'cd /Common; list gtm pool a; list gtm wideip a' </dev/null 2>&1) && [[ -z "$other" ]]
}
udp_start(){
 [[ $# = 0 && "$object" = '@OBJECT@' ]] || return 1
 udp_original=$(udp_gtm) && [[ "$udp_original" =~ ^[a-f0-9]{64}$ ]] &&
  [[ $action = inspect || "$untouched" = "$udp_original" ]]
}
# The pinned probe uses the hostname only when node, pool and virtual
# listings were empty. Its other input is the initially empty VA listing.
udp_empty_ltm(){
 local host address
 host=$(timeout -k 1 15 tmsh -q list sys global-settings hostname </dev/null 2>/dev/null | digest) &&
 address=$(digest </dev/null) && [[ "$host" != "$address" ]] &&
 printf '%s %s' "$host" "$address" | digest
}
udp_generated(){
 local actual projected
 actual=$(scoped_ltm | digest) || return 1
 case "$1" in
  empty) projected=$(timeout -k 1 15 tmsh -q list sys global-settings hostname </dev/null 2>/dev/null | digest) || return 1 ;;
  owned)
   # The strict root projection checks all fields. The entire scoped
   # listing must be byte-identical to this single generated virtual.
   projected=$(timeout -k 1 30 tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 |
    LC_ALL=C awk '
     /^ltm virtual \\/?Common\\/studio_dns_udp \\{$/ {if(count++)exit 1; record=1}
     record {print; if($0=="}")record=0}
     END{if(record || count!=1)exit 1}' | digest) || return 1 ;;
  *) return 1 ;;
 esac
 [[ "$actual" = "$projected" ]]
}
udp_root(){
 timeout -k 1 30 tmsh -q -c 'cd /; list recursive' </dev/null 2>/dev/null | digest
}
udp_other() (
 set -o pipefail
 local current again mode ref expected_root current_extras
 [[ $# = 2 && $paired_kind = udp && "$object" = '@OBJECT@' ]] || exit 1
 case "$1" in
  original)
   ref=$baseline
   mode=empty ;;
  changed)
   [[ "$changed" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 1
   ref=$changed
   mode=owned ;;
  *) exit 1 ;;
 esac
 read -r expected_root current_extras <<< "\${ref#*Standalone }"
 [[ "$expected_root" =~ ^[a-f0-9]{64}$ ]] &&
 [[ $mode = empty || ( "$expected_root" != "$running" && "$current_extras" != "$2" ) ]] &&
 current=$(udp_gtm) && [[ "$current" = "$udp_original" ]] &&
 udp_isolated && udp_address "$mode" &&
 udp_read local "$mode" "$running" && udp_read root "$mode" "$running" &&
 udp_read saved empty "$udp_original" && udp_generated "$mode" &&
 again=$(udp_root) && [[ "$again" = "$expected_root" ]] &&
 file107_peers "$current_extras" "$2" &&
 again=$(udp_gtm) && [[ "$again" = "$current" ]] && printf '%s\\n' "$udp_original"
)
udp_preflight(){
 local missing
 [[ $# = 0 && \${#forward[@]} = 1 && \${#reverse[@]} = 1 &&
    "\${forward[0]}" = '@CHANGE@' && "\${reverse[0]}" = '@UNDO@' &&
    "$udp_missing" =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] &&
 guard_submission && check_scoped_phase original &&
 missing=$(interactive_check '@MISSING@') && [[ "$missing" = "$udp_missing" ]] &&
 guard_submission && check_scoped_phase original && sleep 15 &&
 guard_submission && check_scoped_phase original && batch "\${forward[0]}" &&
 guard_submission && check_scoped_phase original
}
udp_submit_guard(){
 [[ $# = 1 && $paired_kind = udp && "$object" = '@OBJECT@' ]] && guard_submission || return 1
 if [[ "$action" = deploy && $phase = original && "$expected" = "$original" && "$1" = '@CHANGE@' ]];then
  check_scoped_phase original || return 1
 elif [[ ($action = deploy || $action = rollback) && $phase = changed && "$expected" = "$changed" &&
         "$1" = '@UNDO@' ]];then
  check_scoped_phase changed || return 1
 else return 1;fi
 guard_submission
}`.replaceAll('@MISSING@',udp107.change.replace('/Common/dns ','/Common/qa_missing ')).replaceAll('@OBJECT@',udp107.object).replaceAll('@CHANGE@',udp107.change).replaceAll('@UNDO@',udp107.undo);
}
