// Test-only, disposable copies. These are the pinned merge bytes that
// paired verification accepted. There is no assertion of a committed write,
// module startup, router reachability or successful DNS traffic here.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {capacityScope,candidates,originals,provisioningVectors} from './profile107.mjs';

const check=ok=>{if(!ok)throw Error('LINK_107_SCOPE')};
const dc='gtm datacenter /Common/qa_dc';
const object='gtm link /Common/qa_link';
const create=dc+' { description qa }\n'+object+' { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }\n';
const remove='delete '+object+'\ndelete '+dc;
export const link107=Object.freeze({create,remove,object});
export const routingProfile='gtm,ltm';
function record(file,pin){
 const bytes=readFileSync(new URL('../evidence/'+file,import.meta.url),'utf8').replaceAll('\r\n','\n');
 check(hash(bytes)===pin);
 const data=JSON.parse(bytes);
 check(data.version==='1.07'&&data.baselineMatched===true&&data.managementRestored===true&&
  same(data.results.map(r=>r.modules),originals)&&data.results.every(r=>r.version==='17.5.1.6'&&
   r.build==='0.0.25'&&r.status==='DISCARDED'&&r.validationOnly===true&&r.productionApproved===false));
 return data;
}
export function routingCommands(side,step){
 check(arguments.length===2&&['1','2'].includes(side)&&['routing-provision','routing-restore'].includes(step));
 const capacity=record('capacity-107.json','fa5b07a06dcdc4e0679a6a0d77be53647b8eb947d9a812320e606f7d9564d5f4');
 const exact=record('remedy-107-exact.json','c368a3a1d9a43370d116aa1c95eeac629c9112d5666b8e240699a3b9ebafd31f');
 check(capacity.scope===capacityScope()&&candidates.routing==='gtm,lc,ltm'&&routingProfile==='gtm,ltm'&&
  hash(create)==='8559ad6f363ac5618fff3148945483a8dc7489b99c7795261851217bfe0222ca');
 for(const r of capacity.results)check(same(r.checks.filter(c=>c.id==='routing'),[{id:'routing',forward:'CLEAN',combined:'CLEAN'}]));
 for(const r of exact.results)check(same(r.checks.filter(c=>c.id==='link-alone'||c.id==='link-pair'),
  [{id:'link-alone',merge:'REJECTED 01070178:3'},{id:'link-pair',merge:'ACCEPTED'}]));
 const [,all,undo]=provisioningVectors(originals[+side-1]).find(([id])=>id==='routing');
 // The larger request reached ModuleNotLicensed. Test GTM without LC.
 // Discard checks on the actual copy must validate this exact new pair.
 check(all.length===3&&undo.length===3&&all[2]==='modify sys provision lc level nominal'&&undo[0]==='modify sys provision lc level none');
 const forward=all.slice(0,2),inverse=undo.slice(1);
 return step==='routing-provision'?{forward,inverse}:{forward:inverse,inverse:forward};
}

// Historical empty-state survey projector. Its exact bytes are part of
// the listener fixture. See linkTrialInventory for measured live fields.
const projector=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
view,mode,original=sys.argv[1:]
need(view in ("levels","root","link","datacenter") and mode in ("empty","owned"))
stream=getattr(sys.stdin,"buffer",sys.stdin)
if view=="levels":
 data=stream.read(65537)
 need(len(data)<=65536 and data.endswith(b"\n") and not re.search(br"[^a-z0-9{} \t\n-]",data))
 names=set(b"afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb".split())
 words=data.split()
 for i in range(0,len(words),7):
  row=words[i:i+7]
  need(len(row)==7 and row[:2]==[b"sys",b"provision"] and row[3:5]==[b"{",b"level"] and row[6]==b"}")
  need(row[2] in names and row[5]==(b"nominal" if row[2] in (b"ltm",b"gtm") else b"none"))
  names.remove(row[2])
 need(not names)
 sys.exit(0)
full=view=="root"
limit=33554432 if full else 8192
depth=size=lines=0
seen=set()
keys=set()
rest=hashlib.sha256()
quoted=False
tokens=re.compile(br"\x5c.|[\x22{}]")
def read():
 global size,lines
 line=stream.readline(65537)
 if line:
  size+=len(line)
  lines+=1
  need(size<=limit and len(line)<=65536 and lines<=500000 and line.endswith(b"\n"))
  need(not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 return line
def paths(name):
 if full: return (b"Common/"+name,b"/Common/"+name)
 return (name,)
while True:
 line=read()
 if not line: break
 if not depth and line.startswith((b"gtm datacenter ",b"gtm link ")):
  kind=line.split()[1]
  need(not quoted and mode=="owned" and kind not in seen and (full or kind==view.encode("ascii")))
  name=b"qa_link" if kind==b"link" else b"qa_dc"
  need(line in [b"gtm "+kind+b" "+n+b" {\n" for n in paths(name)])
  body=b""
  while True:
   field=read()
   need(field and len(body)+len(field)<1024)
   if field==b"}\n": break
   need(field.startswith(b"    ") and re.match(br"^    [A-Za-z0-9_.{} /-]+\n\Z",field))
   body+=field
  words=body.split()
  if kind==b"link":
   need(len(words)==6 and words[0]==b"datacenter" and words[1] in paths(b"qa_dc") and
    words[2:]==[b"router-addresses",b"{",b"192.0.2.36",b"}"])
  else: need(words==[b"description",b"qa"])
  seen.add(kind)
  continue
 need(full and not re.search(br"qa_link|qa_dc|192\.0\.2\.36",line,re.I))
 rest.update(line)
 if not depth:
  match=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(match and len(line)<=2048 and not quoted)
  key=match.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  if not match.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  depth=0
 else:
  if not quoted and depth==1: need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    need(0<depth<=64)
need(not depth and not quoted)
if full: need(keys and rest.hexdigest()==original)
expected={b"link",b"datacenter"} if full else {view.encode("ascii")}
need(seen==(expected if mode=="owned" else set()))
`;

export function linkInventory(){
 check(!arguments.length&&!projector.includes("'"));
 return `link_read() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 2 && "$object" = 'gtm link /Common/qa_link' && "$running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query
 case "$1" in
  levels) query='list sys provision level' ;;
  root) query='cd /; list recursive' ;;
  link) query='cd /Common; list gtm link' ;;
  datacenter) query='cd /Common; list gtm datacenter' ;;
  *) return 1 ;;
 esac
 timeout -k 1 30 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c '${projector}' "$1" "$2" "$running" 2>/dev/null
)
link_saved(){
 if [[ ! -e /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]];then printf absent
 else [[ -f /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]] && sha256sum /config/bigip_gtm.conf | digest
 fi
}
link_checkpoint=$(link_saved) || exit 81
levels(){
 local current
 link_read levels empty && current=$(link_saved) && [[ "$current" = "$link_checkpoint" ]]
}
empty_objects(){ [[ $# = 0 ]] && link_read datacenter empty && link_read link empty && link_read root empty; }
retained_object(){ [[ $# = 0 ]] && link_read datacenter owned && link_read link owned; }
owned(){ [[ $# = 0 ]] && link_read root owned; }`;
}

// Keep the discarded DNS survey's original helper byte-identical. Only the
// committed link trial expects two new stanzas in the GTM autosave file.
export function linkTrialInventory(){
 check(!arguments.length);
 const old='   need(len(words)==6 and words[0]==b"datacenter" and words[1] in paths(b"qa_dc") and\n'+
  '    words[2:]==[b"router-addresses",b"{",b"192.0.2.36",b"}"])';
 const observed='   need(len(words)==10 and words[0]==b"datacenter" and words[1] in paths(b"qa_dc") and\n'+
  '    words[2]==b"monitor" and words[3] in paths(b"bigip_link") and\n'+
  '    words[4:]==[b"router-addresses",b"{",b"192.0.2.36",b"{",b"}",b"}"])';
 check(projector.split(old).length===2);
 const live=projector.replace(old,observed);
 const file=live
  .replace(' rest.update(line)',' rest.update(line)\n if lines==1 and line.startswith(b"#TMSH-VERSION: "): continue\n if not depth and line==b"\\x0a": continue');
 const read=linkInventory().replace(projector,live).replace('sha256sum /config/bigip_gtm.conf | digest','digest < /config/bigip_gtm.conf');
 return read+`
link_original=$link_checkpoint
[[ $link_original =~ ^[a-f0-9]{64}$ ]] || exit 81
link_project(){
 [[ -f /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]] &&
 /usr/bin/python -E -S -B -c '${file}' root owned "$link_original" </config/bigip_gtm.conf 2>/dev/null
}
link_persisted(){
 local attempt current again
 for attempt in {1..20};do
  current=$(link_saved) || return 1
  if [[ "$current" != "$link_original" ]];then
   link_project && again=$(link_saved) && [[ "$again" == "$current" ]] || return 1
   link_checkpoint=$current
   return 0
  fi
  sleep 2 || return 1
 done
 return 1
}
link_recovered(){
 local attempt current
 for attempt in {1..20};do
  current=$(link_saved) || return 1
  if [[ "$current" == "$link_original" ]];then
   link_checkpoint=$link_original
   return 0
  fi
  [[ "$current" == "$link_checkpoint" ]] || return 1
  sleep 2 || return 1
 done
 return 1
}`;
}

// One fixed file creates two objects. Delete them in dependency order.
export function linkGuest(script){
 check(arguments.length===1&&typeof script==='string');
 const edit=(from,to)=>{
  check(script.split(from).length===2);
  script=script.replace(from,()=>to);
 };
 edit('[[ ($# == 1 && -z $next_create && -z $next_remove) ||\n    ($# == 2 && -n $next_create && -n $next_remove && -n $2) ]]',
  '[[ -z $next_create && -n $next_remove && ( ( $phase = CREATE && $# == 1 ) || ( $phase = DELETE && $# == 2 ) ) ]]');
 edit('inverse=("$remove")',[
  'missing_dc=$(interactive_check "$next_remove") &&',
  ' [[ $missing_dc =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] && baseline || exit 82',
  'echo "MISSING_DC $missing_dc" || exit 83',
  'inverse=("$remove" "$next_remove")'
 ].join('\n'));
 edit("trap 'rm -f -- \"$file\"' EXIT","trap 'rm -f -- \"$file\"' EXIT\n trap 'exit 1' HUP INT TERM");
 edit('[[ $message != *Warning* && $message != *Error* && $message != *failed* ]]',
  '[[ -z "$message" || $message =~ ^[[:space:]]*Loading[[:space:]]configuration[.][.][.][[:space:]]+"$file"[[:space:]]*$ ]]');
 edit('expected=$(snapshot) && retained','link_persisted && expected=$(snapshot) && retained');
 edit('baseline && sleep 2 && baseline || exit 90','link_recovered && baseline && sleep 15 && baseline || exit 90');
 return script;
}
