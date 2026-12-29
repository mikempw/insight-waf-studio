// Compare two independently captured, complete observations on the same
// original VE. No masked or per-family digest can authorize a write or
// stand in for the unmodified running fingerprint.
export const original107Rows=Object.freeze([
 'raw','sslMasked','sslKeys','sslKeyMetadata','sslCertificates','sslProfiles',
 'updateStatus','updateCounters','updateSettings','disk','interfaces','media',
 'management','dns','provisioning','network','ltm','apm','security','rest'
]);

// The TMOS guest has /usr/bin/python. Keep the byte parser compatible with
// Python 2.7 and 3, and keep all values and object names inside the pipeline.
// Never emit a digest of an individual protected value.
const program=String.raw`
import hashlib,re,sys
rows=${JSON.stringify(original107Rows)}
hashes=dict((name,hashlib.sha256()) for name in rows)
def require(ok):
 if not ok: sys.exit(1)

def classify(key):
 for prefix,name in (
  (b"sys file ssl-key","sslKeys"),(b"sys file ssl-cert","sslCertificates"),
  (b"ltm profile client-ssl","sslProfiles"),(b"ltm profile server-ssl","sslProfiles"),
  (b"sys software update-status","updateStatus"),(b"sys software update","updateSettings"),
  (b"sys disk","disk"),(b"net interface","interfaces"),
  (b"sys management-ip","management"),(b"sys management-route","management"),
  (b"sys management-dhcp","management"),(b"sys dns","dns"),
  (b"sys provision","provisioning"),(b"net","network"),(b"ltm","ltm"),
  (b"apm","apm"),(b"security","security")):
  if key==prefix or key.startswith(prefix+b" "): return name
 return "rest"

stream=getattr(sys.stdin,"buffer",sys.stdin)
seen=set()
size=lines=depth=0
quoted=False
tokens=re.compile(br"\x5c.|[\x22{}]")
while True:
 line=stream.readline(65537)
 if not line: break
 size+=len(line)
 lines+=1
 require(size<=33554432 and lines<=500000 and len(line)<=65536)
 require(line.endswith(b"\n") and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 hashes["raw"].update(line)
 masked=line
 if depth==0:
  header=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  require(header and len(line)<=2048 and not quoted)
  key=header.group(1)
  require(key.count(b"\x22")%2==0 and key not in seen and len(seen)<100000)
  seen.add(key)
  family=classify(key)
  if family=="updateSettings": require(key==b"sys software update")
  if family=="sslKeys": require(key.startswith(b"sys file ssl-key "))
  fields=set()
  if not header.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  depth=0
 else:
  if not quoted and depth==1:
   require(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
   if family=="sslKeys" and line.split(None,1)[:1]==[b"passphrase"]:
    require(b"passphrase" not in fields)
    fields.add(b"passphrase")
    require(re.match(br"^    passphrase \$M\$[A-Za-z0-9+/=._$-]{1,320}\n\Z",line))
    masked=b"    passphrase <protected>\n"
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    require(0<depth<=64)
 hashes["sslMasked"].update(masked)
 if family=="sslKeys": hashes["sslKeyMetadata"].update(masked)
 bucket=family
 if depth==1 and not quoted and family in ("interfaces","updateSettings"):
  field=line.split(None,1)[0] if line.strip() else b""
  if family=="updateSettings" and field in (b"check-status",b"errors"):
   require(re.match(br"^    (check-status [a-z-]+|errors [0-9]+)\n\Z",line))
   bucket="updateCounters"
  elif family=="interfaces" and field==b"media-active":
   require(re.match(br"^    media-active [a-zA-Z0-9_.-]+\n\Z",line))
   bucket="media"
  if bucket!=family:
   require(field not in fields)
   fields.add(field)
   hashes[bucket].update(key+b"\n")
 hashes[bucket].update(line)
require(size and seen and not quoted and not depth)
out=getattr(sys.stdout,"buffer",sys.stdout)
out.write(("".join(hashes[name].hexdigest()+"\n" for name in rows)).encode("ascii"))
`;

// Command substitution buffers only hex digests. Discard them all if the
// TMSH process fails, even when its partial stdout happened to parse.
export const original107=String.raw`(
set +x
set -eo pipefail
ulimit -c 0
export LC_ALL=C
result=$(tmsh -q -c 'cd /; list recursive' </dev/null 2>/dev/null |
 /usr/bin/python -E -S -B -c '${program.replaceAll("'","'\\''")}' 2>/dev/null) || exit 65
printf '%s\n' "$result"
)
`;

export function parseOriginal107(stdout){
 if(arguments.length!==1||typeof stdout!=='string'||stdout.length!==original107Rows.length*65)
  throw Error('ORIGINAL_107_INCOMPLETE');
 const values=stdout.split('\n');
 if(values.pop()!==''||values.length!==original107Rows.length||!values.every(v=>/^[a-f0-9]{64}$/.test(v)))
  throw Error('ORIGINAL_107_FORMAT');
 return Object.freeze(Object.fromEntries(original107Rows.map((key,i)=>[key,values[i]])));
}
