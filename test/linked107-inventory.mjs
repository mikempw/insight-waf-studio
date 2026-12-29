// Fixed pair on a disposable copy only. RC.46 proved header presence
// after a merge, not generated defaults or an exact TMSH readback.
import {accessVectors} from './access107.mjs';
import {trialProfile} from './profile107.mjs';

const check=ok=>{if(!ok)throw Error('LINKED_INVENTORY_UNCONFIRMED')};
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const policy='apm policy access-policy /Common/qa_access';
const profile='apm profile access /Common/qa_ap';
const fields=[
 ['app-service','caption','default-ending','generation','items','max-session-timeout','start-item','type'],
 ['accept-languages','access-policy','app-service','auth-domain','cookie-name','customization-group',
  'default-language','defaults-from','description','eps-group','errormap-group','framework-installation-group',
  'general-ui-group','generation','inactivity-timeout','log-settings','logout-uri-include','max-concurrent-sessions',
  'max-session-timeout','modified','named-scope-access','scope','sso-name','type','user-identity-method']
];
function fixture(){
 const rows=accessVectors().filter(([id])=>id==='access-pair');
 check(trialProfile==='apm,asm,ltm'&&JSON.stringify(rows)===JSON.stringify([['access-pair',
  ['create '+policy+' type access-policy','create '+profile+' access-policy /Common/qa_access log-settings add { /Common/default-log-setting }'],
  ['delete '+profile,'delete '+policy]]]));
}

// The scoped reads expose only the pair. The root listing additionally
// contains eleven generated APM objects. Hash those observed bytes on the
// guest in listing order, allowing only the shared creation timestamp to
// vary. The independent diagnostic still describes just the two inputs.
const projector=String.raw`
import datetime,hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
mode,baseline=sys.argv[1:]
need(mode in ("empty","before","local","owned","diagnose"))
local=mode in ("empty","local")
prefix=b"" if local else b"Common/"
policy=b"apm policy access-policy "+prefix+b"qa_access"
profile=b"apm profile access "+prefix+b"qa_ap"
log=b"apm log-setting "+prefix+b"default-log-setting"
allowed=[[x.encode("ascii") for x in group] for group in ${JSON.stringify(fields)}]
stream=getattr(sys.stdin,"buffer",sys.stdin)
rest=hashlib.sha256()
owned=hashlib.sha256()
ownedHeader=re.compile(br"^apm [a-z -]+ "+prefix+br"qa_(?:ap|access)[A-Za-z._0-9-]* \{( \})?\n\Z")
clock=re.compile(br"^    (create-time|last-update-time) (\d{4}-\d\d-\d\d:\d\d:\d\d:\d\d)\n\Z")
counts={b"create-time":0,b"last-update-time":0}
stamp=None
ownedCount=0
keys=set()
seen=[set(),set()]
body=[[],[]]
size=lines=depth=0
quoted=related=False
tokens=re.compile(br"\x5c.|[\x22{}]")
while True:
 line=stream.readline(65537)
 if not line: break
 size+=len(line)
 lines+=1
 need(size<=33554432 and lines<=500000 and len(line)<=65536)
 need(line.endswith(b"\n") and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 field=False
 if not depth:
  header=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(header and len(line)<=2048 and not quoted)
  key=header.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  if local: need(key.startswith((b"apm policy access-policy ",b"apm profile access ",b"apm log-setting ")))
  index=0 if key==policy else 1 if key==profile else -1
  selected=bool(ownedHeader.match(line)) if mode!="diagnose" else index>=0
  if selected: ownedCount+=1
  if not header.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  depth=0
 else:
  if depth==1 and not quoted:
   field=True
   need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
   if index>=0:
    item=line.split(None,1)
    if item and item[0] in allowed[index]:
     need(item[0] not in seen[index])
     seen[index].add(item[0])
  for token in tokens.finditer(line):
   value=token.group()
   if value==b"\x22": quoted=not quoted
   elif not quoted and value in (b"{",b"}"):
    depth+=1 if value==b"{" else -1
    need(0<depth<=128)
 if index>=0:
  need(len(body[index])<4096)
  body[index].append(line)
 if selected:
  match=clock.match(line) if field and mode!="diagnose" else None
  if match:
   name,when=match.groups()
   need(not local and (stamp is None or stamp==when))
   if stamp is None:
    try: datetime.datetime(*[int(x) for x in re.split(br"[-:]",when)])
    except ValueError: sys.exit(1)
    stamp=when
   counts[name]+=1
   line=b"    "+name+b" STAMP\n"
  owned.update(line)
 else:
  if re.search(br"qa_(?:access|ap)",line.lower()): related=True
  rest.update(line)
need(not quoted and not depth)
need(log in keys if local else len(keys)>ownedCount)
kind=b"    type access-policy\n"
binding=b"    access-policy "+prefix+b"qa_access\n"
setting=prefix+b"default-log-setting"
logs=[b"    log-settings { "+setting+b" }\n",b"    log-settings {\n        "+setting+b"\n    }\n"]
pb,ab=[b"".join(x) for x in body]
logMatches=any(b"\n"+x in ab for x in logs)
if mode=="diagnose":
 exactPolicy=pb==policy+b" {\n"+kind+b"}\n"
 exactProfile=any(ab==profile+b" {\n"+content+b"}\n" for logline in logs for content in (binding+logline,logline+binding))
 flags=[policy in keys,profile in keys,kind in body[0],binding in body[1],
        logMatches,exactPolicy,exactProfile,related,rest.hexdigest()==baseline]
 names=[",".join(x.decode("ascii") for x in a if x in s) or "-" for a,s in zip(allowed,seen)]
 print(" ".join([str(int(x)) for x in flags]+names))
else:
 need(not related)
 if mode in ("empty","before"): need(ownedCount==0)
 else:
  need(policy in keys and profile in keys and binding in body[1] and logMatches)
  if local:
   need(ownedCount==2 and stamp is None)
   need(owned.hexdigest()=="c52bdd8ce68544628cb79c35ecded929fc91043fdb5500a1b3a04cb35e0f534d")
  else:
   need(ownedCount==13 and counts[b"create-time"]==6 and counts[b"last-update-time"]==6)
   need(owned.hexdigest()=="b912bce3bf19ec8b5f095aa411a234f1c303c1b8dee2ef66f55b4c18be720566")
 if mode=="empty": print(rest.hexdigest())
 else: need(rest.hexdigest()==baseline)
`;

export function linkedInventory(){
 check(arguments.length===0);
 fixture();
 return `linked_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 [[ $# == 2 && "$2" =~ ^[a-f0-9]{64}$ ]] || return 1
 case "$1" in
  empty|local)
   for query in 'apm policy access-policy' 'apm profile access' 'apm log-setting'; do
    tmsh -q -c "cd /Common; list $query" </dev/null 2>&1 || return 1
   done ;;
  before|owned) tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 ;;
  *) return 1 ;;
 esac | /usr/bin/python -E -S -B -c ${quote(projector)} "$1" "$2" 2>/dev/null
)
linked_scoped_base=''
empty_objects(){
 local scoped
 [[ $# == 0 ]] && scoped=$(linked_projection empty "$running") && [[ "$scoped" =~ ^[a-f0-9]{64}$ ]] &&
  linked_projection before "$running" && [[ -z "$linked_scoped_base" || "$scoped" = "$linked_scoped_base" ]] || return 1
 linked_scoped_base=$scoped
}
retained_object(){ [[ $# == 0 ]] && linked_projection local "$linked_scoped_base"; }
owned(){ [[ $# == 0 ]] && linked_projection owned "$running"; }`;
}

// Standalone diagnostic only, never a preimage check or a permit.
export function linkedDiagnosticProgram(ref){
 check(arguments.length===1&&ref?.disposableCopy===true&&ref.modules===trialProfile&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&[ref.boot,ref.running,ref.saved,ref.point,ref.target,ref.config].every(hex));
 fixture();
 return [
  'set +x','exec 2>/dev/null','set -eo pipefail','ulimit -c 0','unset LC_ALL',
  'same_copy(){',
  ' local boot saved',
  ' boot=$(sha256sum /proc/sys/kernel/random/boot_id | cut -c1-64) &&',
  ' saved=$(sha256sum /config/bigip.conf /config/bigip_base.conf | sha256sum | cut -c1-64) &&',
  ' [[ "$boot" = '+ref.boot+' && "$saved" = '+ref.saved+' ]]',
  '}',
  'same_copy || exit 71',
  "result=$(timeout -k 1 30 tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 | /usr/bin/python -E -S -B -c "+quote(projector)+" diagnose "+ref.running+') || exit 72',
  'same_copy || exit 73',
  'printf "LINKED107 %s\\n" "$result"'
 ].join('\n');
}

export function parseLinkedDiagnostic(line){
 check(arguments.length===1&&typeof line==='string'&&line.length<=1024&&/^[a-zA-Z0-9 ,-]+$/.test(line));
 const [tag,...parts]=line.split(' ');
 check(tag==='LINKED107'&&parts.length===11&&parts.slice(0,9).every(s=>s==='1'||s==='0'));
 const [policyPresent,profilePresent,typeMatches,bindingMatches,logMatches,exactPolicy,exactProfile,
  related,remainderMatches]=parts.slice(0,9).map(s=>s==='1');
 const [policyFields,profileFields]=parts.slice(9).map((s,i)=>{
  const names=s==='-'?[]:s.split(',');
  let last=-1;
  for(const name of names){
   const index=fields[i].indexOf(name);
   check(index>last);
   last=index;
  }
  return names;
 });
 check((policyPresent||!policyFields.length)&&(profilePresent||!profileFields.length)&&
  (!typeMatches||policyFields.includes('type'))&&(!bindingMatches||profileFields.includes('access-policy'))&&
  (!logMatches||profileFields.includes('log-settings'))&&(!exactPolicy||typeMatches&&policyFields.length===1)&&
  (!exactProfile||bindingMatches&&logMatches&&profileFields.length===2));
 return {policyPresent,profilePresent,typeMatches,bindingMatches,logMatches,exactPolicy,exactProfile,
  related,remainderMatches,policyFields,profileFields};
}
