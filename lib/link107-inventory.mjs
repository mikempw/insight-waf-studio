// Shared fixed lifecycle contract. Tested byte-for-byte against the attended guard.
const check=ok=>{if(!ok)throw Error('LINK_107_SCOPE')};
const dc='gtm datacenter /Common/qa_dc';
const object='gtm link /Common/qa_link';
const create=dc+' { description qa }\n'+object+' { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }\n';
const remove='delete '+object+'\ndelete '+dc;
export const link107=Object.freeze({create,remove,object});
export const routingProfile='gtm,ltm';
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

// Install the saved-file reader before the first snapshot. The same
// checkpoint is bound again in the LTM peer digest on every invocation.
export function linkSaved107(){
 const script=linkTrialInventory();
 const start=script.indexOf('link_saved(){'),end=script.indexOf('link_checkpoint=');
 check(!arguments.length&&start>0&&end>start);
 return script.slice(start,end);
}
export function linkPlanInventory(){
 check(!arguments.length);
 return linkTrialInventory().replace(linkSaved107(),'')+`
# The journal carries the pre-merge GTM hash in 'untouched'. The raw
# snapshot separately binds this hash with the scoped LTM and saved files.
# A later rollback starts with a fresh read of the retained autosave.
if [[ $action = rollback ]];then
 [[ "$untouched" =~ ^[a-f0-9]{64}$ && "$link_checkpoint" != "$untouched" ]] || exit 82
 link_original=$untouched
fi
# A Link Controller file is never a transaction command. Only its fixed
# two-step inverse may reach submit, in the measured dependency order.
link_submit_guard(){
 [[ $# == 2 && $paired_kind = link && $phase = changed && $expected = "$changed" &&
    ( $action = deploy || $action = rollback ) &&
    $1 = "delete gtm link /Common/qa_link" && $2 = "delete gtm datacenter /Common/qa_dc" ]] &&
 guard_submission && check_scoped_phase changed
}
`;
}
