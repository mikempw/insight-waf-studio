# Guest-only. A disposable synthetic value is never sent to a directory.
# TMSH requires a regular path. This is a private temporary file on a disposable copy.
import ctypes,hashlib,os,re,resource,stat,subprocess,sys,tempfile
def need(ok):
 if not ok:raise RuntimeError()
def private():
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 os.umask(0o077)
 need(os.geteuid()==0)
 # TMOS aliases /var/tmp to /shared/tmp on this VE. Both the link and
 # target must be root-owned, with no writable intermediate directory.
 path=os.path.realpath("/var/tmp")
 need(path in ("/var/tmp","/shared/tmp"))
 need(os.lstat("/var/tmp").st_uid==0)
 for parent in {"/var",os.path.dirname(path)}:
  meta=os.lstat(parent)
  need(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022)
 need(os.path.samestat(os.stat("/var/tmp"),os.lstat(path)))
 # The entire helper (including the mapping below) must stay resident on a
 # host with swap. Never alter the appliance's memory or swap configuration.
 with open("/proc/swaps","rb") as f:
  rows=f.read(65536).splitlines()
 need(rows and rows[0].startswith(b"Filename"))
 if len(rows)>1:
  need(ctypes.CDLL(None).mlockall(1|2)==0)
def run():
 import mmap
 private()
 folder=os.lstat(os.path.realpath("/var/tmp"))
 need(stat.S_ISDIR(folder.st_mode) and folder.st_uid==0 and folder.st_mode & stat.S_ISVTX)
 with tempfile.NamedTemporaryFile(dir="/var/tmp",prefix="studio-ldap-",suffix=".conf",mode="w+b") as f:
  meta=os.fstat(f.fileno())
  need(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and stat.S_IMODE(meta.st_mode)==0o600 and meta.st_nlink==1)
  # No credential can enter an argv, environment, shell expansion, private
  # controller journal, SSH frame or diagnostic response.
  path=f.name
  need(os.path.samestat(meta,os.lstat(path)))
  fields=b"apm aaa ldap /Common/qa_ldap { address 192.0.2.22 admin-dn cn=reader,dc=example,dc=invalid"
  template=fields+b" admin-encrypted-password @EPHEMERAL@ use-pool disabled }\n"
  need(hashlib.sha256(template).hexdigest()=="b35e398a099b1ddb3bc44e65ccd6a9cbfb82a55bdec3326e238125e0e9307a90")
  args=["tmsh","-q","load","sys","config"]
  def invoke(verify):
   need(os.path.samestat(meta,os.lstat(path)) and os.lstat(path).st_nlink==1)
   return subprocess.run(args+(["verify"] if verify else [])+["merge","file",path],
    stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=40)
  rejected=fields+b" }\n"
  need(f.write(rejected)==len(rejected))
  f.flush()
  r=invoke(True)
  # Classify only the static negative control, before generating a value.
  if r.returncode!=1: sys.exit(121 if r.returncode==0 else 122)
  if b"01071176:3:" not in r.stdout:
   if re.search(br"(?i)permission|does not exist|cannot open|no such file|not found",r.stdout): sys.exit(123)
   if re.search(br"(?m)^01[0-9a-fA-F]{6}:3:",r.stdout): sys.exit(124)
   sys.exit(125)
  need(r.returncode==1 and re.findall(br"(?m)^([0-9a-fA-F]{8}:[0-9]+):",r.stdout)==[b"01071176:3"] and b"warning" not in r.stdout.lower())
  f.seek(0)
  actual=template.replace(b"@EPHEMERAL@",os.urandom(24).hex().encode("ascii"))
  f.truncate(len(actual))
  with mmap.mmap(f.fileno(),len(actual),access=mmap.ACCESS_WRITE) as mem:
   try:
    mem[:]=actual
    r=invoke(True)
    need(r.returncode==0 and r.stdout.split()==[b"Validating",b"configuration...",path.encode("ascii")])
    need(mem[:]==actual)
    print("VALIDATED",flush=True)
    need(sys.stdin.buffer.readline(16)==b"CREATE\n")
    need(mem[:]==actual)
    r=invoke(False)
    need(r.returncode==0 and r.stdout.split() in ([],[b"Loading",b"configuration...",path.encode("ascii")]))
   finally:
    mem[:]=b"\0"*len(mem)
    mem.flush()
  f.truncate(0)
  os.fsync(f.fileno())
 need(not os.path.lexists(path))
 print("COMMITTED",flush=True)
try:run()
except SystemExit:raise
except BaseException as err:
 trace=err.__traceback__
 while trace.tb_next and trace.tb_next.tb_frame.f_code.co_name!="need":trace=trace.tb_next
 sys.exit(min(trace.tb_lineno,119))
