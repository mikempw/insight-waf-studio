# Read-only namespace projection for two fixed detached objects. The
# controller checks the full observed deployment scope independently.
protection_inventory() (
 [[ $# == 2 ]] || return 1
 local kind=$1 target=$2 query body projection state peers hash
 unset LC_ALL
 set -o pipefail
 case "$kind $target" in
  'apm url-filter /Common/qa_filter')
   query='cd /Common; list apm url-filter description'
   body='description qa' ;;
  'security bot-defense profile /Common/qa_bot')
   query='cd /Common; list security bot-defense profile api-access-strict-mitigation'
   body='api-access-strict-mitigation disabled' ;;
  *) return 1 ;;
 esac
 # Validate both arguments independently so their boundary cannot move.
 [[ "$target" = /Common/qa_filter || "$target" = /Common/qa_bot ]] || return 1
 projection=$(
  { tmsh -q -c "$query" </dev/null 2>&1 && printf 'STUDIO_END\n'; } |
  LC_ALL=C awk -v kind="$kind" -v target="$target" -v expected="$body" '
   function fail(){bad=1;exit 1}
   ended || length($0)>1024 || NR>768 {fail()}
   $0=="STUDIO_END" {if(inside)fail();ended=1;next}
   !inside {
    if(index($0,kind " ")!=1 || !/ [{]$/)fail()
    name=substr($0,length(kind)+2,length($0)-length(kind)-3)
    sub(/^\/?Common\//,"",name)
    if(name!~/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ || length(name)>127)fail()
    name="/Common/" name
    if(seen[tolower(name)]++ || (tolower(name)==tolower(target) && name!=target))fail()
    inside=1;field="";next
   }
   $0=="}" {
    if(field=="")fail()
    if(name==target){
     if(field!=expected)fail()
     found=1
    }else peers=peers name " " field "\n"
    inside=0;next
   }
   {
    if(field!="")fail()
    if(kind=="apm url-filter"){
     if($0!~/^    description ("[^"[:cntrl:]]*"|[A-Za-z0-9_.\/-]+)$/)fail()
    }else if($0!~/^    api-access-strict-mitigation (enabled|disabled)$/)fail()
    field=substr($0,5)
   }
   END{
    if(bad || inside || !ended)exit 1
    printf "%s|%s",(found?"PRESENT":"ABSENT"),peers
   }'
 ) || return 1
 state=${projection%%|*}
 peers=${projection#*|}
 [[ "$state" = PRESENT || "$state" = ABSENT ]] || return 1
 hash=$(printf '%s' "$peers" | sha256sum) || return 1
 hash=${hash%% *}
 [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || return 1
 if [[ "$state" = PRESENT ]]; then
  printf '%s %s { %s }\n' "$kind" "$target" "$body"
 fi
 printf '# studio-protection %s %s %s %s COMPLETE\n' "$kind" "$target" "$state" "$hash"
)

# Read-only projection in the same guest as the plan guards. The controller
# compares the digest across inspection, submission, readback and rollback.
# Never omit a stanza based only on its name. The whole root view stays on
# the device, including the generated bot responses and private peer data.
protection_other() (
 set +x
 set -o pipefail
 unset LC_ALL
 ulimit -c 0 || return 1
 [[ $# == 1 && ( $1 = original || $1 = changed ) ]] || return 1
 local family state projection marker peers result
 case "$extension_kind:$extension_name" in
  'apm url-filter:/Common/qa_filter') family=filter ;;
  'security bot-defense profile:/Common/qa_bot') family=bot ;;
  *) return 1 ;;
 esac

 # Only the exact three-module profile has paired worker receipts.
 { tmsh -q list sys provision level </dev/null 2>&1 && echo STUDIO_END; } |
 LC_ALL=C awk '
  function fail(){bad=1;exit 1}
  ended || NR>768 || length($0)>1024 {fail()}
  $0=="STUDIO_END" {if(inside)fail();ended=1;next}
  !inside {
   if($0!~/^sys provision [a-z][a-z0-9-]* [{]$/ || seen[$3]++)fail()
   name=$3;inside=1;next
  }
  inside==1 {
   if($0=="    level nominal"){active[name]=1;count++}
   else if($0!="    level none")fail()
   inside=2;next
  }
  inside==2 {if($0!="}")fail();inside=0}
  END{if(bad||!ended||inside||count!=3||!active["apm"]||!active["asm"]||!active["ltm"])exit 1}
 ' || return 1

 projection=$(protection_inventory "$extension_kind" "$extension_name") || return 1
 state=ABSENT
 [[ $1 = original ]] || state=PRESENT
 marker=${projection##*$'\n'}
 peers=${marker% COMPLETE}
 peers=${peers##* }
 [[ $peers =~ ^[a-f0-9]{64}$ &&
    $marker = "# studio-protection $extension_kind $extension_name $state $peers COMPLETE" ]] || return 1

 # Parse complete top-level declarations. A multiline page can contain
 # unindented text, so the fixed bot stanza is consumed as a single block.
 # Preserve literal bytes outside the one measured object, including the
 # final LF. Only the comparison digest may leave the worker.
 result=$(tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 |
  /usr/bin/python -E -S -B -c '
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
family,phase,peers=sys.argv[1:]
bot=family=="bot"
kind=b"security bot-defense profile " if bot else b"apm url-filter "
name=b"qa_bot" if bot else b"qa_filter"
target=kind+b"Common/"+name
aliases=(target.lower(),kind+b"/common/"+name,kind+name)
stream=getattr(sys.stdin,"buffer",sys.stdin)
rest=hashlib.sha256()
keys=set()
tokens=re.compile(br"\x5c.|[\x22{}]")
size=count=depth=0
quoted=found=False
def read():
 global size,count
 line=stream.readline(65537)
 if line:
  size+=len(line)
  count+=1
  need(size<=33554432 and count<=500000 and len(line)<=65536)
  need(line.endswith(b"\n") and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 return line
while True:
 line=read()
 if not line: break
 if depth==0:
  header=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(header and len(line)<=2048 and not quoted)
  key=header.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  if key.lower().replace(b"\x22",b"") in aliases:
   need(phase=="changed" and not found and line==target+b" {\n")
   found=True
   if bot:
    block=hashlib.sha256(line)
    for i in range(2,84):
     part=read()
     need(part and len(part)<=32769 and (part==b"}\n")== (i==83))
     block.update(part)
    need(block.hexdigest()=="351792993586645532c28ac4614b38ef89251b5661e2fd33801a2b5d9bd2aa9b")
   else:
    need(read()==b"    description qa\n" and
         read()==b"    url-filter-type url-filter-swg-lite\n" and read()==b"}\n")
   continue
  if not header.group(2): depth=1
 elif depth==1 and not quoted and line==b"}\n":
  depth=0
 else:
  if depth==1 and not quoted:
   need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
  for token in tokens.finditer(line):
   value=token.group()
   if value==b"\x22": quoted=not quoted
   elif not quoted and value in (b"{",b"}"):
    depth+=1 if value==b"{" else -1
    need(0<depth<=128)
 rest.update(line)
need(not depth and not quoted and len(keys)>int(found) and found==(phase=="changed"))
print(hashlib.sha256(target+b"\n"+peers.encode("ascii")+b"\n"+rest.digest()).hexdigest())
' "$family" "$1" "$peers" 2>/dev/null) || return 1
 [[ "$result" =~ ^[a-f0-9]{64}$ ]] || return 1
 printf '%s\n' "$result"
)
