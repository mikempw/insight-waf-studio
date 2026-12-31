# Only digests leave this on-guest projection. No secret or ciphertext is
# ever included in an assertion message or returned to Studio.
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
view,mode,original=sys.argv[1:]
need(view in ("local","namespace","root") and mode in ("empty","owned") and re.fullmatch("[a-f0-9]{64}",original))
raw=sys.stdin.buffer.read(33554433)
need(len(raw)<=33554432 and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",raw))
need(not raw or raw.endswith(b"\n"))
name=b"apm aaa ldap "+(b"qa_ldap" if view=="local" else b"Common/qa_ldap")
lines=raw.splitlines(True)
owned=False
seen=False
block=[]
other=hashlib.sha256()
for line in lines:
 need(len(line)<=65536)
 if owned:
  if line==b"}\n":
   owned=False
   continue
  need(re.fullmatch(br"    [A-Za-z0-9,=.$:/+_%@ \x22-]+\n",line) and len(block)<4)
  block.append(line)
 elif line.startswith(b"apm aaa ldap "):
  need(not seen and mode=="owned" and line==name+b" {\n")
  owned=seen=True
 else:
  need(view=="root" and not re.search(br"qa_ldap|192\.0\.2\.22\b|cn=reader,dc=example,dc=invalid",line,re.I))
  other.update(line)
need(not owned and seen==(mode=="owned"))
if view=="root":
 need(other.hexdigest()==original and len(raw)>0)
if seen:
 need(len(block)==4)
 fields={}
 for line in block:
  tokens=line.split()
  need(len(tokens)==2 and tokens[0] not in fields)
  fields[tokens[0]]=tokens[1]
 need(fields.get(b"address")==b"192.0.2.22" and fields.get(b"use-pool")==b"disabled")
 need(fields.get(b"admin-dn") in [b"cn=reader,dc=example,dc=invalid",b"\x22cn=reader,dc=example,dc=invalid\x22"])
 need(re.fullmatch(br"\$M\$[A-Za-z0-9=+/.]{1,32}\$[A-Za-z0-9=+/.]{16,1024}",fields.get(b"admin-encrypted-password",b"")))
print(hashlib.sha256(raw).hexdigest()+" "+hashlib.sha256(b"".join(block)).hexdigest())
