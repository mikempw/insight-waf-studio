// Read-only inventory for two *alternative* detached file lifecycle trials.
// The supervisor must pin the standalone copy, its complete module profile,
// licensing and original digest, then validate the inverse against MCPD.
// Neither namespace ownership nor a successful read proves traffic behavior.
const key='ltm lsn-pool /Common/qa_lsn';
const members='members { 192.0.2.0/28 }';
const fixed=fields=>Object.freeze({key,merge:key+' { '+fields+' }\n',undo:'delete '+key});
const forms=Object.freeze({
 lsn:fixed(members),
 napt:fixed('mode napt '+members+' translation-port-range 4000-5000 client-connection-limit 100')
});
export function cgnat107(family){
 if(arguments.length!==1||typeof family!=='string'||!Object.hasOwn(forms,family))throw Error('CGNAT_107_SCOPE');
 return forms[family];
}
export function cgnatUndo(family,merge,undo){
 if(arguments.length!==3)return false;
 try{
  const form=cgnat107(family);
  return merge===form.merge&&undo===form.undo;
 }catch{return false}
}

// Python 2.7/3, raw bytes. The ordinary listing may omit default mode.
// Require a separate explicit mode read even for the members-only case.
// The TMSH reference uses low:high. Accept either separator only on
// readback of the exact limits. The fixed merge bytes always use low-high.
// https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_lsn-pool/
const projector=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
family,view,baseline=sys.argv[1:]
need(family in ("lsn","napt"))
stream=getattr(sys.stdin,"buffer",sys.stdin)
def read(limit):
 data=stream.read(limit+1)
 need(len(data)<=limit)
 return data
if view=="levels":
 words=read(65536).split()
 modules={}
 for i in range(0,len(words),7):
  row=words[i:i+7]
  need(len(row)==7 and row[:2]==[b"sys",b"provision"] and row[3:5]==[b"{",b"level"] and row[6]==b"}")
  name=row[2]
  need(re.match(br"^[a-z][a-z0-9-]*\Z",name) and name not in modules and row[5] in (b"nominal",b"none"))
  modules[name]=row[5]
 need(modules.get(b"ltm")==modules.get(b"cgnat")==b"nominal")
 sys.exit(0)
if view=="empty":
 need(not read(1))
 sys.exit(0)
local=b"ltm lsn-pool qa_lsn {\n"
root=(b"ltm lsn-pool Common/qa_lsn {\n",b"ltm lsn-pool /Common/qa_lsn {\n")
if view=="mode":
 data=read(256)
 need(data.startswith(local) and re.match(br"^[ \t]+mode[ \t]+napt\n\}\n\Z",data[len(local):]))
 sys.exit(0)
need(view in ("before","owned","local","namespace"))
full=view in ("before","owned")
headers=(local,) if view=="local" else root
def check_pool(body):
 words=body.split()
 fields=set()
 while words:
  name=words.pop(0)
  need(name not in fields)
  fields.add(name)
  if name==b"egress-interfaces-disabled":
   # TMOS emits this flag even when the declaration omits interfaces.
   continue
  if name==b"members":
   need(words[:3]==[b"{",b"192.0.2.0/28",b"}"])
   words=words[3:]
  else:
   need(words)
   value=words.pop(0)
   if name==b"mode": need(value==b"napt")
   elif name==b"client-connection-limit": need(value==b"100")
   elif name==b"translation-port-range": need(value in (b"4000-5000",b"4000:5000"))
   else: need(False)
 fields.discard(b"mode")
 expected={b"members",b"egress-interfaces-disabled"}
 if family=="napt": expected.update([b"client-connection-limit",b"translation-port-range"])
 need(fields==expected)
rest=hashlib.sha256()
body=None
keys=set()
lines=size=depth=0
quoted=False
tokens=re.compile(br"\x5c.|[\x22{}]")
address=re.compile(br"(?<![0-9])192\.0\.2\.0*(?:1[0-5]|[0-9])(?![0-9])")
def get():
 global size,lines
 line=stream.readline(65537)
 if line:
  size+=len(line)
  lines+=1
  need(size<=33554432 and lines<=500000 and len(line)<=65536 and line.endswith(b"\n"))
  need(not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 return line
while True:
 line=get()
 if not line: break
 if depth==0 and line in headers:
  need(view!="before" and body is None and not quoted)
  body=b""
  while True:
   line=get()
   if line==b"}\n": break
   need(line.startswith((b" ",b"\t")) and len(body)+len(line)<=1024)
   body+=line
  check_pool(body)
  continue
 # No other pool, target reference, dynamic pool selection or explicit
 # address inside the fixture network is included in this narrow trial.
 lower=line.lower()
 need(full and b"qa_lsn" not in lower and b"lsn::pool" not in lower and not address.search(line))
 rest.update(line)
 if depth==0:
  match=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(match and len(line)<=2048 and not quoted)
  name=match.group(1)
  need(not name.startswith(b"ltm lsn-pool ") and name.count(b"\x22")%2==0 and name not in keys and len(keys)<100000)
  keys.add(name)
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
need(not quoted and depth==0)
if full: need(keys and rest.hexdigest()==baseline)
if view!="before":
 need(body is not None)
 sys.stdout.write(hashlib.sha256(body).hexdigest())
`;

export function cgnatInventory(family){
 if(arguments.length!==1||projector.includes("'"))throw Error('CGNAT_107_SCOPE');
 const form=cgnat107(family);
 return `cgnat_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 1 && "$object" = '${form.key}' && "$running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query
 case "$1" in
  levels) query='list sys provision level' ;;
  empty|namespace) query='cd /; list ltm lsn-pool recursive' ;;
  mode) query='cd /Common; list ltm lsn-pool qa_lsn mode' ;;
  local) query='cd /Common; list ltm lsn-pool qa_lsn' ;;
  before|owned) query='cd /; list recursive' ;;
  *) return 1 ;;
 esac
 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c '${projector}' '${family}' "$1" "$running" 2>/dev/null
)
empty_objects(){
 [[ $# == 0 ]] && cgnat_projection levels && cgnat_projection empty && cgnat_projection before
}
retained_object(){
 [[ $# == 0 ]] && cgnat_projection levels && cgnat_projection mode && cgnat_projection local >/dev/null
}
owned() (
 set +x
 local scoped pools full
 [[ $# == 0 ]] && cgnat_projection levels && cgnat_projection mode &&
  scoped=$(cgnat_projection local) && pools=$(cgnat_projection namespace) && full=$(cgnat_projection owned) &&
  [[ "$scoped" =~ ^[a-f0-9]{64}$ && "$scoped" = "$pools" && "$scoped" = "$full" ]]
)`;
}
