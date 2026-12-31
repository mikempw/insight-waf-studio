// Test-only, read-only. RC.47 matched a second analytics edit starting with
// an explicit empty stanza. RC.47 and RC.52 did not restore an absent one.
// Do not use this guard to initialize the stanza or to waive service testing.
export const telemetryRepeat107=Object.freeze({
 change:'modify analytics global-settings offbox-protocol tcp offbox-tcp-addresses replace-all-with { 192.0.2.18 } offbox-tcp-port 514',
 undo:'modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0'
});

// Rebuild the exact original stream by putting back only the literal empty
// stanza in place of the one verified active object. Never delete an empty
// line from the comparison, reorder declarations, or ignore sibling fields.
const projection=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
view,phase,base,current=sys.argv[1:]
need(view in ("root","effective") and phase in ("empty","owned"))
need(all(re.match(r"^[0-9a-f]{64}\Z",s) for s in (base,current)))
need((phase=="empty")== (base==current))
source=getattr(sys.stdin,"buffer",sys.stdin)
original=hashlib.sha256()
raw=hashlib.sha256()
name=b"analytics global-settings"
empty=name+b" { }\n"
seen=owned=quoted=False
size=lines=depth=0
keys=set()
tokens=re.compile(br"\x5c.|[\x22{}]")
def check_fields(body):
 expected={b"offbox-protocol":b"none",b"offbox-tcp-addresses":b"none",b"offbox-tcp-port":b"0"}
 if phase=="owned":
  expected={b"offbox-protocol":b"tcp",b"offbox-tcp-addresses":b"{ 192.0.2.18 }",b"offbox-tcp-port":b"514"}
 words=body.split()
 while words:
  key=words.pop(0)
  need(key in expected)
  value=expected.pop(key).split()
  need(words[:len(value)]==value)
  del words[:len(value)]
 need(not expected)
while True:
 line=source.readline(65537)
 if not line: break
 size+=len(line)
 lines+=1
 need(size<=33554432 and lines<=500000 and len(line)<=65536 and line.endswith(b"\n"))
 need(not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 raw.update(line)
 if not depth:
  match=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(match and len(line)<=2048 and not quoted)
  key=match.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  owned=key.startswith(name)
  if owned:
   need(not seen and key==name)
   seen=True
   if view=="root":
    need((phase=="empty")== (line==empty))
    original.update(empty)
   else: need(not match.group(2))
   body=b""
  else: need(view=="root")
  if not match.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  if owned: check_fields(body)
  depth=0
 else:
  if not quoted and depth==1: need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
  if owned:
   need(len(body)+len(line)<=512 and re.match(br"^    [a-z0-9.{} \-]+\n\Z",line))
   body+=line
  for t in tokens.finditer(line):
   token=t.group()
   if token==b"\x22": quoted=not quoted
   elif not quoted and token in (b"{",b"}"):
    depth+=1 if token==b"{" else -1
    need(0<depth<=128)
 if not owned: original.update(line)
need(seen and not quoted and not depth)
if view=="root":
 need(len(keys)>1 and original.hexdigest()==base and raw.hexdigest()==current)
`;

// With the attended guest's snapshot and digest functions, require a bound
// baseline, the expected current snapshot and the enrolled saved-file pair.
// The caller must independently bind the boot, lock, copy and provision levels.
export function telemetryRepeatInventory107(){
 if(arguments.length||projection.includes("'"))throw Error('TELEMETRY_REPEAT_SCOPE');
 return `telemetry_repeat() (
 set -o pipefail
 set +x
 unset LC_ALL
 ulimit -c 0 || return 1
 [[ $# = 4 && $4 =~ ^[0-9a-f]{64}$ ]] || return 1
 local phase=$1 before=$2 want=$3 saved_pair=$4 baseline current ltm network
 [[ "$before" =~ ^17[.]5[.]1[.]6[[:space:]]0[.]0[.]25[[:space:]]nominal[[:space:]]Standalone([[:space:]][a-f0-9]{64}){3}$ ]] || return 1
 read -r _ _ _ _ baseline ltm network <<< "$before"
 read -r _ _ _ _ current _ <<< "$want"
 [[ "$before" = "17.5.1.6 0.0.25 nominal Standalone $baseline $ltm $network" &&
    "$want" = "17.5.1.6 0.0.25 nominal Standalone $current $ltm $network" &&
    "$current" =~ ^[a-f0-9]{64}$ ]] || return 1
 case "$phase" in
  empty) [[ "$want" = "$before" ]] || return 1 ;;
  owned) [[ "$want" != "$before" ]] || return 1 ;;
  *) return 1 ;;
 esac
 telemetry_scope(){
  local observed stored
  observed=$(snapshot) && [[ "$observed" = "$want" ]] &&
   stored=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ "$stored" = "$saved_pair" ]]
 }
 telemetry_project(){ /usr/bin/python -E -S -B -c '${projection}' "$1" "$phase" "$baseline" "$current" 2>/dev/null; }
 telemetry_scope &&
  timeout -k 1 30 tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 | telemetry_project root &&
  timeout -k 1 15 tmsh -q -c 'list analytics global-settings offbox-protocol offbox-tcp-addresses offbox-tcp-port' </dev/null 2>&1 | telemetry_project effective &&
  telemetry_scope
)`;
}
