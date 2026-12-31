// Detached scheduler fixture only. Accept no actual SMTP listener and no
// existing mail/report objects. Do not print or persist the running root.
const parser=String.raw`
import datetime,hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
mode,before,after,mail,report,hour=sys.argv[1:]
need(mode in ("EMPTY","MAIL","REPORT","CHANGED"))
need(all(re.match(r"^[a-f0-9]{64}\Z",s) for s in (before,after,mail,report)))
full=getattr(sys.stdin,"buffer",sys.stdin).read(33554433)
need(len(full)<=33554432 and full.count(b"\0")==1)
data,direct=full.split(b"\0")
need(len(direct)<=2048 and b"\r" not in direct)
need(0<len(data)<=33554432 and data.endswith(b"\n") and not re.search(br"[\0-\x08\x0b-\x1f\x7f]",data))
def digest(v): return hashlib.sha256(v).hexdigest()
need(digest(data)==after==mail)
def extract(label,obj,want,fields,path=br" /?Common/"):
 global data
 hits=list(re.finditer(b"^"+label+b" ",data,re.M))
 need(len(hits)==int(want))
 if not want: return
 start=hits[0].start()
 header=re.match(label+path+obj+br" \{\n",data[start:])
 need(header)
 body=start+header.end()
 end=data.find(b"\n}\n",body)
 need(body<end<body+2048)
 for line in data[body:end].split(b"\n"):
  match=re.match(br"^    ([a-z-]+) (.+)\Z",line)
  need(match and match.group(1) in fields)
  need(re.match(fields.pop(match.group(1))+br"\Z",match.group(2)))
 need(not fields)
 data=data[:start]+data[end+3:]
need(not re.search(br"^analytics http scheduled-report ",data,re.M))
extract(b"sys smtp-server",b"mail",mode!="EMPTY",{
 b"from-address":br"studio@example\.invalid",
 b"smtp-server-host-name":br"127\.0\.0\.1",b"smtp-server-port":b"65252"
})
need(digest(data)==before)
# On this VE the scheduler is visible only through a direct listing.
# Preserve that complete listing across the change and its inverse.
if mode in ("EMPTY","MAIL"):
 need(direct==b"")
 print("ABSENT")
 sys.exit(0)
data=direct
need(re.match(r"^[0-9]{10}\Z",hour))
start=datetime.datetime.strptime(hour,"%Y%m%d%H")
stamp=start.strftime("%Y-%m-%d:%H").encode("ascii")
due=(start+datetime.timedelta(hours=1)).strftime("%Y-%m-%d:%H:00:00").encode("ascii")
extract(b"analytics http scheduled-report",b"studio_http",True,{
 b"predefined-report-name":br"\"Top blocked URLs\"",
 b"frequency":b"every-6-hours" if mode=="CHANGED" else b"every-24-hours",
 b"first-time":stamp+br":[0-4][0-9]:[0-5][0-9]",
 b"next-time":due,
 b"include-total":b"enabled",b"email-addresses":br"\{ review@example\.invalid \}",
 b"smtp-config":b"mail"
},b" ")
need(data==b"")
if mode=="CHANGED":
 old=b"    frequency every-6-hours\n"
 need(direct.count(old)==1)
 direct=direct.replace(old,b"    frequency every-24-hours\n")
need(digest(direct)==report)
print("MATCH")
`;
export function reportInventory107(){
 if(arguments.length)throw Error('REPORT_INVENTORY');
 return String.raw`
report_closed(){
 # Loopback has no SMTP peer, including wildcard IPv4/IPv6 sockets.
 awk 'FNR==1{if($2!="local_address" || $4!="st")exit 1;headers++;next}
      NF<10 || $2!~/:[[:xdigit:]]+$/ || toupper($2)~/:FEE4$/ {exit 1}
      END{if(headers!=2)exit 1}' /proc/net/tcp /proc/net/tcp6
}
report_inventory(){
 (timeout -k 1 15 tmsh -q -c 'cd /; list recursive' </dev/null &&
  printf '\0' && report_listing) |
  /usr/bin/python -E -S -B -c '${parser}' "$@" "$hour" | grep -Exq 'ABSENT|MATCH'
}
report_listing(){
 timeout -k 1 15 tmsh -q -c 'cd /Common; list analytics http scheduled-report' </dev/null
}
report_digest(){ report_listing | digest; }
`;
}
