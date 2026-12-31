// Detached FPS trial on a disposable standalone VE. The supervisor binds
// the target, license, boot and snapshot, and checks the inverse with MCPD.
// These reads establish ownership only, never listener or traffic behavior.
const key='security anti-fraud profile /Common/qa_fraud';
export const fps107=Object.freeze({key,merge:key+' { description qa }\n',undo:'delete '+key});
export function fpsUndo(merge,undo){
 return arguments.length===2&&merge===fps107.merge&&undo===fps107.undo;
}

// Python 2.7/3. Keep every unrelated byte. A quoted or nested header is
// never a top-level profile. Validate the MCPD-generated profile structure and
// require byte agreement between the three independent views of the body.
const projector=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
view,baseline=sys.argv[1:]
stream=getattr(sys.stdin,"buffer",sys.stdin)
if view=="levels":
 data=stream.read(65537)
 need(len(data)<=65536 and data.endswith(b"\n") and not re.search(br"[^a-z0-9{} \t\n-]",data))
 words=data.split()
 seen=set()
 active=set()
 for i in range(0,len(words),7):
  row=words[i:i+7]
  need(len(row)==7 and row[:2]==[b"sys",b"provision"] and row[3:5]==[b"{",b"level"] and row[6]==b"}")
  name=row[2]
  need(re.match(br"^[a-z][a-z0-9-]*\Z",name) and name not in seen and row[5] in (b"nominal",b"none"))
  seen.add(name)
  if row[5]==b"nominal": active.add(name)
 need(active=={b"ltm",b"fps"})
 sys.exit(0)
# Only the FPS property query emits this exact leading diagnostic.
# Preserve every other byte and still require the command to exit cleanly.
warning=b"[api-status-warning] security/anti-fraud/profile, properties : deprecated : parameter\n"
# Paths and identifiers are generated at merge time. Only their values
# vary. Pin field order, nesting, delimiters and the two literal values.
shape=b"""    alert-path /ID/
    alert-token-header ID
    app-service none
    auto-transactions {
        strong-integrity {
            parameter ID
        }
    }
    config-location /ID/
    cookies {
        client-side ID
        components-state ID
        encryption-disabled ID
        fingerprint ID
        html-field-obfuscation ID
        malware-forensic ID
        malware-guid ID
        rules ID
        secure-alert ID
        secure-channel ID
        transaction-data ID
        user-inspection ID
        user-name ID
    }
    description qa
    fingerprint {
        location /ID.EXT
    }
    forensic {
        alert-path /ID/
        cloud-config-path /ID/
        exe-location /ID.EXT
        self-post-location /ID.EXT
        skip-path /ID/
    }
    javascript-location /ID/
    javascript-removal-location /ID.EXT
    malware {
        bait-location /ID.EXT
        flash-cookie-location /ID.EXT
        same-domain-scripts-validation-header ID
        self-bait-header ID
        source-integrity-location /ID/
    }
    phishing {
        alert-path /ID/
        css-attribute-name ID
        css-location /ID.EXT
        image-location /ID.EXT
    }
    referrer-info-header ID
    risk-engine-path /ID/
    suggested-username-header ID
"""
ident=br"[A-Za-z0-9]{1,64}"
pattern=re.escape(shape).replace(b"ID",ident).replace(b"EXT",br"[A-Za-z0-9]{1,12}")
def body_ok(data):
 need(len(data)<=8192 and re.match(pattern+br"\Z",data))
if view in ("empty","namespace"):
 # The FPS-specific listing includes two installed profiles that are not
 # in the recursive root listing. Keep their bytes opaque and ordered.
 data=stream.read(1048577)
 need(len(data)<=1048576)
 if data.startswith(warning): data=data[len(warning):]
 if view=="namespace":
  # Remove exactly one new top-level profile. Its entire body
  # must also match the direct and recursive reads byte for byte.
  match=re.search(br"^security anti-fraud profile /?Common/qa_fraud \{\n("+pattern+br")\}\n",data,re.M)
  need(match)
  body_ok(match.group(1))
  left,right=data[:match.start()],data[match.end():]
  need(not left or left.endswith(b"}\n"))
  need(not right or re.match(br"security anti-fraud profile /?Common/(?:access-logonpage-protection-datasafe|antifraud) \{\n",right))
  data=left+right
 need(data.count(b"\n")==217 and data.endswith(b"\n") and b"qa_fraud" not in data.lower())
 need(hashlib.sha256(data).hexdigest()=="e2839eba62731765057e7ca8c8b362fda2c176314502fa7592c8217a508bf4e8")
 if view=="namespace": sys.stdout.write(hashlib.sha256(match.group(1)).hexdigest())
 sys.exit(0)
need(view in ("before","owned","local"))
full=view in ("before","owned")
headers=(b"security anti-fraud profile qa_fraud {\n",) if view=="local" else (
 b"security anti-fraud profile Common/qa_fraud {\n",b"security anti-fraud profile /Common/qa_fraud {\n")
rest=hashlib.sha256()
body=None
keys=set()
lines=size=depth=0
quoted=False
tokens=re.compile(br"\x5c.|[\x22{}]")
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
 if view=="local" and lines==1 and line==warning: continue
 if depth==0 and line in headers:
  need(view!="before" and body is None and not quoted)
  body=b"".join(get() for _ in range(shape.count(b"\n")))
  body_ok(body)
  need(get()==b"}\n")
  continue
 need(full and b"qa_fraud" not in line.lower())
 rest.update(line)
 if depth==0:
  match=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(match and len(line)<=2048 and not quoted)
  name=match.group(1)
  need(not name.startswith(b"security anti-fraud profile ") and name.count(b"\x22")%2==0 and name not in keys and len(keys)<100000)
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

export function fpsInventory(){
 if(arguments.length||projector.includes("'"))throw Error('FPS_107_SCOPE');
 return `fps_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 1 && "$object" = '${fps107.key}' && "$running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query
 case "$1" in
  levels) query='list sys provision level' ;;
  empty|namespace) query='cd /;list security anti-fraud profile recursive' ;;
  local) query='cd /Common; list security anti-fraud profile qa_fraud' ;;
  before|owned) query='cd /; list recursive' ;;
  *) return 1 ;;
 esac
 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c '${projector}' "$1" "$running" 2>/dev/null
)
empty_objects(){
 [[ $# == 0 ]] && fps_projection levels && fps_projection empty && fps_projection before
}
retained_object(){
 [[ $# == 0 ]] && fps_projection levels && fps_projection local >/dev/null
}
owned() (
 set +x
 local scoped profiles full
 [[ $# == 0 ]] && fps_projection levels &&
  scoped=$(fps_projection local) && profiles=$(fps_projection namespace) && full=$(fps_projection owned) &&
  [[ "$scoped" =~ ^[a-f0-9]{64}$ && "$scoped" = "$profiles" && "$scoped" = "$full" ]]
)`;
}

// The installed namespace is appliance-specific. The trial permit pins
// the measured baseline for one slot. Never accept a caller-supplied hash.
export const fpsFirst='e2839eba62731765057e7ca8c8b362fda2c176314502fa7592c8217a508bf4e8';
export const fpsSecond='6ba46ce4573e5a5c0075f61ec973a7162e8ebfac06f50d646bd995038f5d5cb7';
export function fpsTrialInventory(name){
 if(arguments.length!==1||!['F5BIGIP1','F5BIGIP2'].includes(name))throw Error('FPS_107_SCOPE');
 const script=fpsInventory();
 if(script.split(fpsFirst).length!==2)throw Error('FPS_107_BASELINE');
 return name==='F5BIGIP1'?script:script.replace(fpsFirst,fpsSecond);
}

// Built-ins are absent from the global listing. Include their digest
// in the controller's unchanged peer fingerprint across every phase.
// The attended trials above still accept only the measured slot's bytes.
export function fpsPlanInventory(){
 if(arguments.length)throw Error('FPS_107_SCOPE');
 const original=fpsInventory();
 const condition='need(hashlib.sha256(data).hexdigest()=="'+fpsFirst+'")';
 const check='defaults=hashlib.sha256(data).hexdigest()\n need(defaults in ("'+fpsFirst+'","'+fpsSecond+'"))\n if scoped:\n  sys.stdout.write(defaults)\n  sys.exit(0)';
 const script=original.replace('empty|namespace)', 'empty|namespace|original_scope|changed_scope)')
  .replace('stream=getattr', 'scoped=view in ("original_scope","changed_scope")\nif scoped: view="empty" if view=="original_scope" else "namespace"\nstream=getattr')
  .replace(condition,check);
 if(!script.includes(check)||!script.includes('original_scope|changed_scope)')||!script.includes('scoped=view in'))throw Error('FPS_107_BASELINE');
 return script;
}
