"""Assemble a private benchmark manifest from local files. No device access."""
from pathlib import Path
import argparse,json,os,subprocess
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("base",type=Path)
parser.add_argument("target")
parser.add_argument("new_manifest",type=Path)
parser.add_argument("--network",type=Path)
parser.add_argument("--case",nargs=3,action="append",required=True,metavar=("MODE","EXPECT","FILE"))
args=parser.parse_args()
def read(path):
 if not path.is_file() or path.stat().st_size>33554432:raise ValueError()
 return path.read_bytes().decode('utf8')
try:
 if not 1<=len(args.case)<=50:raise ValueError()
 doc=dict(base=read(args.base),target=args.target,cases=[])
 if args.network:doc["network"]=read(args.network)
 for i,(mode,expect,file) in enumerate(args.case,1):
  if mode not in ('transaction','merge') or expect not in ('FAIL','PASS') or Path(file).stat().st_size>32768:raise ValueError()
  doc["cases"].append(dict(id=f'case-{i}',mode=mode,expect=expect,change=read(Path(file))))
 text=json.dumps(doc,separators=(',',':'),ensure_ascii=False).encode()
 if len(text)>33554432:raise ValueError()
 os.umask(0o077)
 with args.new_manifest.open('xb') as f:f.write(text)
except (ValueError,OSError,UnicodeError):
 parser.error("Check UTF-8 inputs, case fields, sizes and new output filename.")
tool=Path(__file__).resolve().parents[1]/'bin/linux-x86_64/bigip-offline'
raise SystemExit(subprocess.run([tool,'benchmark',args.new_manifest,'--dry-run']).returncode)
