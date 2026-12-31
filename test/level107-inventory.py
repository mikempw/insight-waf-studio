# Read the global root only from stdin. Never output the inventory. Admit a
# changed saved pair only when replacing one exact ASM level reconstructs
# the complete original pair. At recovery the raw bytes must match directly.
import hashlib,os,re,stat,sys
def need(ok):
 if not ok: sys.exit(1)
def sha(data):
 return hashlib.sha256(data).hexdigest()
def read(src):
 data=src.read(33554433)
 need(len(data)<=33554432 and data.endswith(b"\n") and b"\x00" not in data)
 return data
def startup(path):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,"rb") as f:
  need(stat.S_ISREG(os.fstat(fd).st_mode))
  return read(f)
def pair(files):
 return sha(b"".join(sha(data).encode("ascii")+b"  "+path.encode("ascii")+b"\n" for path,data in files))
def count(data):
 return len(re.findall(br"^sys provision asm(?:\s|$)",data,re.M))
def preimage(data,level):
 line=b"sys provision asm {\n    level "+level+b"\n}\n"
 need(count(data)==1 and (b"\n"+data).count(b"\n"+line)==1)
 return data.replace(line,b"sys provision asm {\n    level nominal\n}\n",1)
phase,base,now,stored,saved=sys.argv[1:]
need(phase in ("nominal","minimum"))
need(all(re.match(r"^[a-f0-9]{64}\Z",v) for v in (base,now,stored,saved)))
active=phase=="minimum"
root=read(getattr(sys.stdin,"buffer",sys.stdin))
need(sha(root)==now and (now!=base)==active)
need(sha(preimage(root,phase.encode("ascii")))==base)
files=[(path,startup(path)) for path in ("/config/bigip.conf","/config/bigip_base.conf")]
need(pair(files)==stored and sum(count(d) for _,d in files)==1)
level=b"minimum" if stored!=saved else b"nominal"
need(active or stored==saved)
need(pair([(p,preimage(d,level) if count(d) else d) for p,d in files])==saved)
