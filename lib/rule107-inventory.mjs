// One detached, return-only rule. The caller binds the snapshot, module
// profile and session, verifies the merge and checks the inverse on-device.
// This projection only reads the target and the full recursive inventory.
import {fixedRuleControls} from './fixed-rule106.mjs';

const key='ltm rule /Common/qa_rule';
const merge=key+' {\n    when HTTP_REQUEST { return }\n}\n';
if(fixedRuleControls.detached!==merge)throw Error('RULE_107_SCOPE');
export const rule107=Object.freeze({key,merge,undo:'delete '+key});
export function ruleUndo(declaration,undo){
 return arguments.length===2&&declaration===rule107.merge&&undo===rule107.undo;
}

// Read raw bytes in Python 2.7 or 3. Preserve every unrelated byte. A
// matching string inside a nested object or quoted value cannot identify
// the new top-level rule. Reject any other occurrence of its name, even in
// a reference, a different partition or a case variant.
const projector=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
mode,baseline=sys.argv[1:]
need(mode in ("before","local","owned"))
scoped=mode=="local"
# Keep the local read unqualified. A recursive header may use either
# spelling of the same absolute Common path. Do not rewrite sibling bytes.
headers=(b"ltm rule qa_rule {\n",) if scoped else (
 b"ltm rule Common/qa_rule {\n",b"ltm rule /Common/qa_rule {\n")
stream=getattr(sys.stdin,"buffer",sys.stdin)
rest=hashlib.sha256()
keys=set()
depth=size=lines=0
quoted=False
body=None
tokens=re.compile(br"\x5c.|[\x22{}]")
def line_bytes():
 global size,lines
 line=stream.readline(65537)
 if line:
  size+=len(line)
  lines+=1
  need(size<=33554432 and lines<=500000 and len(line)<=65536)
  need(line.endswith(b"\n") and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 return line
while True:
 line=line_bytes()
 if not line: break
 if depth==0 and line in headers:
  need(mode!="before" and body is None and not quoted)
  body=b""
  # Permit layout changes only inside the fixed stanza. A newline in
  # the event header, a second command or an extra property is invalid.
  while True:
   line=line_bytes()
   need(line and len(body)+len(line)<=1024)
   body+=line
   if body.count(b"}")==2: break
   need(body.count(b"}")<2)
  need(re.match(br"^[ \t\n]*when[ \t]+HTTP_REQUEST[ \t]+\{[ \t\n]*return[ \t\n]*\}[ \t\n]*\}\n\Z",body))
  continue
 need(not scoped and b"qa_rule" not in line.lower())
 rest.update(line)
 if depth==0:
  header=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(header and len(line)<=2048 and not quoted)
  key=header.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  if not header.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  depth=0
 else:
  if not quoted and depth==1:
   need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    need(0<depth<=64)
need(not quoted and depth==0)
if not scoped: need(keys and rest.hexdigest()==baseline)
if mode!="before":
 need(body is not None)
 sys.stdout.write(hashlib.sha256(body).hexdigest())
`;

export function ruleInventory(){
 if(arguments.length||projector.includes("'"))throw Error('RULE_107_SCOPE');
 return `rule_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 1 && "$object" = '${rule107.key}' && "$running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query
 case "$1" in
  local) query='cd /Common; list ltm rule qa_rule' ;;
  before|owned) query='cd /; list recursive' ;;
  *) return 1 ;;
 esac
 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c '${projector}' "$1" "$running" 2>/dev/null
)
empty_objects(){ [[ $# == 0 ]] && rule_projection before >/dev/null; }
retained_object(){ [[ $# == 0 ]] && rule_projection local >/dev/null; }
owned() (
 set +x
 local scoped_digest global_digest
 [[ $# == 0 ]] && scoped_digest=$(rule_projection local) && global_digest=$(rule_projection owned) &&
  [[ "$scoped_digest" =~ ^[a-f0-9]{64}$ && "$scoped_digest" = "$global_digest" ]]
)`;
}
