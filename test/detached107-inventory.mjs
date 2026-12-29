// Read-only components for an isolated copy. RC46 checked the declaration
// header after merge. It did not pin the generated properties or any folder.
// A different representation must stop the lifecycle pending new evidence.
import {vectors} from './module106-survey.mjs';
import {trialProfile} from './profile107.mjs';

const check=ok=>{if(!ok)throw Error('DETACHED_INVENTORY_UNCONFIRMED')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const dosExact=['app-service','creation-time','creation-user','description','last-modified-time','modify-user'];
function fixture(family){
 check((family==='app'||family==='dos')&&trialProfile==='apm,asm,ltm');
 const [kind,name,body,fields]=family==='app'?
  ['sys application service','qa_app','template none',
   ['description','device-group','execute-action','lists','metadata','strict-updates','tables','template','traffic-group','variables']]:
  ['security dos profile','qa_dos','description qa',
   [...dosExact,'application','custom-signatures','dos-network','http-whitelist','protocol-dns','protocol-sip','whitelist'].sort()];
 const key=kind+' /Common/'+name;
 const rows=vectors().filter(([id])=>id===family);
 check(rows.length===1&&rows[0][1].length===1&&rows[0][1][0]==='create '+key+' '+body&&
  rows[0][2].length===1&&rows[0][2][0]==='delete '+key);
 return {kind,name,body,fields,key};
}

// The measured DoS profile has six properties, including server-assigned
// ownership and timestamps. Reconstruct the complete eight-line object.
// The OS account comes from the guest, never from an environment variable.
const dosMatch=String.raw`def exact_profile():
 import datetime,os,pwd
 user=pwd.getpwuid(os.geteuid()).pw_name.encode("ascii")
 need(re.match(br"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z",user))
 stamp=re.search(br"\n    creation-time ([0-9]{4}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2})\n",stanza)
 if not stamp: return False
 stamp=stamp.group(1)
 try: datetime.datetime(*[int(x) for x in re.split(br"[-:]",stamp)])
 except ValueError: return False
 return stanza==(target+b" {\n    app-service none\n    creation-time "+stamp+
  b"\n    creation-user "+user+b"\n"+field+b"    last-modified-time "+stamp+
  b"\n    modify-user "+user+b"\n}\n")
exact=found and exact_profile()`;

// TMOS /usr/bin/python may be 2.7. Hash raw byte strings, including
// whitespace, final LF and siblings. Handle quoted multiline content
// without treating the text of a declaration as a real top-level object.
function projector({kind,name,body,fields}){
 const dos=name==='qa_dos';
 return String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
mode,baseline=sys.argv[1:]
need(mode in ("empty","local","before","owned","diagnose"))
local=mode in ("empty","local")
kind=b"${kind}"
name=b"${name}"
field=b"    ${body}\n"
allowed=[s.encode("ascii") for s in ${JSON.stringify(fields)}]
target=kind+b" "+(name if local else b"Common/"+name)
${dos?'':String.raw`expected=target+b" {\n"+field+b"}\n"`+'\n'}stream=getattr(sys.stdin,"buffer",sys.stdin)
rest=hashlib.sha256()
size=lines=depth=0
quoted=inside=found=matched=folder=nested=reference=False
stanza=b""
keys=set()
seen=set()
tokens=re.compile(br"\x5c.|[\x22{}]")
while True:
 line=stream.readline(65537)
 if not line: break
 lines+=1
 size+=len(line)
 need(size<=33554432 and lines<=500000 and len(line)<=65536)
 need(line.endswith(b"\n") and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 if depth==0:
  header=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(header and len(line)<=2048 and not quoted)
  key=header.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  if local: need(key.startswith(kind+b" "))
  inside=key==target
  if inside:
   need(not found)
   found=True
  elif name in key.lower():
   if key.startswith(b"sys folder "): folder=True
   if b".app/" in key.lower(): nested=True
  if not header.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  depth=0
 else:
  if depth==1 and not quoted:
   need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
   if inside:
    item=line.split(None,1)
    if item and item[0] in allowed:
     need(item[0] not in seen)
     seen.add(item[0])
    if line==field: matched=True
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    need(0<depth<=64)
 if inside:
  need(len(stanza)+len(line)<=1048576)
  stanza+=line
 else:
  if name in line.lower(): reference=True
  rest.update(line)
need(not quoted and depth==0)
${dos?dosMatch:'exact=stanza==expected'}
if not local: need(len(keys)>int(found))
same=rest.hexdigest()==baseline
if mode=="diagnose":
 flags=[found,matched,exact,folder,nested,reference,same]
 print(" ".join([str(int(x)) for x in flags]+[x.decode("ascii") for x in allowed if x in seen]))
else:
 need(not reference and (local or same))
 need(exact if mode in ("owned","local") else not found)${dos?`
 if exact: sys.stdout.write(hashlib.sha256(stanza[len(target):]).hexdigest())`:''}
`;
}

// Never print the metadata comparison over the lifecycle channel. Compare
// both views inside owned(), including when invoked without a previous read.
const dosChecks=`retained_object(){ [[ $# == 0 ]] && detached_projection local >/dev/null; }
owned() (
 set +x
 local scoped_digest global_digest
 [[ $# == 0 ]] && scoped_digest=$(detached_projection local) && global_digest=$(detached_projection owned) &&
  [[ "$scoped_digest" =~ ^[a-f0-9]{64}$ && "$scoped_digest" = "$global_digest" ]]
)`;

// On the measured combined copy, "template none" creates a nested service
// and a separate folder. Only these complete top-level stanzas belong to
// the trial. Everything between them remains in the root fingerprint.
const appProjector=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
mode,baseline=sys.argv[1:]
need(mode in ("empty","before","local","owned"))
local=mode in ("empty","local")
held=mode in ("local","owned")
prefix=b"" if local else b"Common/"
group=prefix+b"traffic-group-1"
service=b"sys application service "+prefix+b"qa_app.app/qa_app {\n"
folder=b"sys folder "+prefix+b"qa_app.app {\n"
inherited=(b"    device-group none\n"
 b"    inherited-devicegroup true\n"
 b"    inherited-traffic-group true\n")
traffic=b"    traffic-group "+group+b"\n"
pair=[
 (service,inherited+b"    lists none\n    metadata none\n    strict-updates disabled\n    tables none\n"+
  traffic+b"    variables none\n}\n"),
 (folder,b"    app-service /Common/qa_app.app/qa_app\n"+inherited+traffic+b"}\n")
]
stream=getattr(sys.stdin,"buffer",sys.stdin)
rest=hashlib.sha256()
size=lines=depth=count=0
keys=set()
quoted=False
tokens=re.compile(br"\x5c.|[\x22{}]")
while True:
 line=stream.readline(65537)
 if not line: break
 size+=len(line)
 lines+=1
 need(size<=33554432 and lines<=500000 and len(line)<=65536)
 need(line.endswith(b"\n") and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 if depth==0:
  if held and count<len(pair) and line==pair[count][0]:
   body=pair[count][1]
   need(stream.read(len(body))==body)
   size+=len(body)
   lines+=body.count(b"\n")
   need(size<=33554432 and lines<=500000)
   count+=1
   continue
  header=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(header and len(line)<=2048 and not quoted)
  key=header.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  if not header.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  depth=0
 else:
  if depth==1 and not quoted: need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    need(0<depth<=64)
 need(b"qa_app" not in line.lower())
 rest.update(line)
need(not quoted and depth==0 and count==(2 if held else 0))
if not local: need(keys and rest.hexdigest()==baseline)
`;

// The lifecycle independently checks boot, provisioning, saved files,
// readiness, the complete running state and the policy for each submit.
export function detachedInventory(family){
 check(arguments.length===1);
 const f=fixture(family);
 return `detached_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 1 && "$object" = '${f.key}' && "$running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query
 case "$1" in
  empty|local) query='cd /Common; list ${family==='app'?'recursive':f.kind}' ;;
  before|owned) query='cd /; list recursive' ;;
  *) return 1 ;;
 esac
 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c ${quote(family==='app'?appProjector:projector(f))} "$1" "$running" ${family==='dos'?'2>/dev/null':'>/dev/null 2>&1'}
)
empty_objects(){ [[ $# == 0 ]] && detached_projection empty && detached_projection before; }
${family==='dos'?dosChecks:`retained_object(){ [[ $# == 0 ]] && detached_projection local; }
owned(){ [[ $# == 0 ]] && detached_projection owned; }`}`;
}

// Separate from every lifecycle guard. Never treat a diagnostic as
// authorization, even when the target and all other bytes match.
// The historical app diagnostic checks the original flat path. It reports
// nested paths as related objects and cannot approve the measured pair.
export function detachedDiagnosticProgram(ref,family){
 check(arguments.length===2&&ref?.disposableCopy===true&&ref.modules===trialProfile&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&[ref.boot,ref.running,ref.saved,ref.point,ref.target,ref.config].every(hex));
 const f=fixture(family);
 return [
  'set +x','exec 2>/dev/null','set -eo pipefail','ulimit -c 0','unset LC_ALL',
  'same_copy(){',
  ' local boot saved',
  ' boot=$(sha256sum /proc/sys/kernel/random/boot_id | cut -c1-64) &&',
  ' saved=$(sha256sum /config/bigip.conf /config/bigip_base.conf | sha256sum | cut -c1-64) &&',
  ' [[ "$boot" = '+ref.boot+' && "$saved" = '+ref.saved+' ]]',
  '}',
  'same_copy || exit 71',
  "result=$(timeout -k 1 30 tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 | /usr/bin/python -E -S -B -c "+quote(projector(f))+" diagnose "+ref.running+') || exit 72',
  'same_copy || exit 73',
  'printf "DETACHED107 '+family+' %s\\n" "$result"'
 ].join('\n');
}
export function parseDetachedDiagnostic(family,line){
 check(arguments.length===2&&typeof line==='string'&&line.length<=256&&/^[a-zA-Z0-9 -]+$/.test(line));
 const {body,fields:allowed}=fixture(family);
 const [tag,id,...parts]=line.split(' ');
 check(tag==='DETACHED107'&&id===family&&parts.length>=7&&parts.slice(0,7).every(x=>x==='0'||x==='1'));
 const [present,fieldMatches,exact,folder,nested,related,remainderMatches]=parts.slice(0,7).map(x=>x==='1');
 const fields=parts.slice(7);
 let last=-1;
 for(const name of fields){
  const index=allowed.indexOf(name);
  check(index>last);
  last=index;
 }
 const expected=family==='dos'?dosExact:['template'];
 check((present||!fields.length)&&(!fieldMatches||fields.includes(body.split(' ')[0]))&&
  (!exact||fieldMatches&&fields.join(' ')===expected.join(' '))&&(!(folder||nested)||related));
 return {present,fieldMatches,exact,folder,nested,related,remainderMatches,fields};
}
