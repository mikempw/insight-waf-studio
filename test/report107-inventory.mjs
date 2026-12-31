// Detached scheduler fixture only. Accept no actual SMTP listener and no
// existing mail/report objects. Do not print or persist the running root.
const parser=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
mode,before,after,mail,report=sys.argv[1:]
need(mode in ("EMPTY","MAIL","REPORT","CHANGED"))
need(all(re.match(r"^[a-f0-9]{64}\Z",s) for s in (before,after,mail,report)))
data=getattr(sys.stdin,"buffer",sys.stdin).read(33554433)
need(0<len(data)<=33554432 and data.endswith(b"\n") and not re.search(br"[\0-\x08\x0b-\x1f\x7f]",data))
def digest(v): return hashlib.sha256(v).hexdigest()
need(digest(data)==after)
def extract(label,obj,want,fields):
 global data
 hits=list(re.finditer(b"^"+label+b" ",data,re.M))
 need(len(hits)==int(want))
 if not want: return
 start=hits[0].start()
 header=re.match(label+br" /?Common/"+obj+br" \{\n",data[start:])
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
is_report=mode in ("REPORT","CHANGED")
if mode=="CHANGED":
 old=b"    frequency every-6-hours\n"
 need(data.count(old)==1 and digest(data.replace(old,b"    frequency every-24-hours\n"))==report)
extract(b"analytics http scheduled-report",b"studio_http",is_report,{
 b"predefined-report-name":br"\"Top blocked URLs\"",
 b"frequency":b"every-6-hours" if mode=="CHANGED" else b"every-24-hours",
 b"first-time":br"(?:now|[0-9]{4}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}:[0-9]{2})",
 b"include-total":b"enabled",b"email-addresses":br"\{ review@example\.invalid \}",
 b"smtp-config":br"(?:/?Common/)?mail"
})
need(digest(data)==mail)
extract(b"sys smtp-server",b"mail",mode!="EMPTY",{
 b"from-address":br"studio@example\.invalid",
 b"smtp-server-host-name":br"127\.0\.0\.1",b"smtp-server-port":b"65252"
})
need(digest(data)==before)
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
 timeout -k 1 15 tmsh -q -c 'cd /; list recursive' |
  /usr/bin/python -E -S -B -c '${parser}' "$@"
}
`;
}
