// Passive diagnostic for the recorded 113 -> 114 GiB transition only.
// Never feed a projection, or a digest of it, to checkpoint admission.
import {createHash} from 'node:crypto';

const sha=s=>createHash('sha256').update(s).digest('hex');
const valid=s=>typeof s==='string'&&s.length===64&&/^[a-f0-9]+$/.test(s);
function check(ok){if(!ok)throw Error('Resize evidence incomplete')}

// Python 2 on this VE, Python 3 for fixture tests. Hash bytes as received.
// Only the historical layout comparison omits a line. Unlike its older
// collector, refuse software update stanzas instead of skipping them.
const oldDisk={size:115712,free:39132};
const currentDisk={size:116736,free:40156};
function deviceProgram(source,target){
 return String.raw`
import sys,hashlib,re
def require(ok):
 if not ok: sys.exit(1)
stream=getattr(sys.stdin,"buffer",sys.stdin)
raw,full,partial,layout=[hashlib.sha256() for i in range(4)]
seen=set()
def once(label):
 require(label not in seen)
 seen.add(label)
section=None
total=0
for line in stream:
 total+=len(line)
 require(total<=33554432 and line.endswith(b"\n"))
 raw.update(line)
 if line.startswith(b"sys software update-status "): sys.exit(1)
 if line.startswith(b"sys disk logical-disk "):
  require(section is None and re.match(br"^sys disk logical-disk [^\s{}]+ \{$",line))
  once("disk")
  section="disk"
 elif line.startswith(b"sys file ssl-key "):
  require(section is None and re.match(br"^sys file ssl-key [^\s{}]+ \{$",line))
  section="key"
 elif line==b"}\n": section=None
 elif section and not line.startswith(b" "): sys.exit(1)
 omit=False
 if line.lstrip().startswith(b"passphrase "):
  require(section=="key" and re.match(br"^    passphrase \$M\$\S+$",line))
  once("protected")
  omit=True
 if section=="disk" and line.split()[:1] in ([b"size"],[b"vg-free"],[b"vg-in-use"]):
  if line==b"    size ${source.size}\n":
   once("size")
   line=b"    size ${target.size}\n"
  elif line==b"    vg-free ${source.free}\n": once("free")
  elif line==b"    vg-in-use ${source.used??76360}\n":
   once("used")
   line=b"    vg-in-use 76360\n"
  else: sys.exit(1)
 if not omit: partial.update(line)
 if section=="disk" and line==b"    vg-free ${source.free}\n": line=b"    vg-free ${target.free}\n"
 full.update(line)
 if not omit: layout.update(line)
require(section is None and len(seen)==5)
for h in (raw,full,partial,layout): print(h.hexdigest())
`;
}
// Keep the same field constraints on both boots. The unadjusted copy
// comparison also supplies a control for the protected-line omission.
export const projection=deviceProgram(currentDisk,oldDisk);
export const restoredLayout=deviceProgram(oldDisk,oldDisk);
export const restoredAt114=deviceProgram(oldDisk,currentDisk);
const trialProjection=deviceProgram({size:126976,free:50396},oldDisk);
const expandedProjection=deviceProgram({size:116736,free:32904,used:83612},oldDisk);
export function resizeScript(copy=false){
 return `set -eo pipefail
export LC_ALL=C
tmsh -q -c 'cd /; list recursive' </dev/null 2>/dev/null | /usr/bin/python -c '${copy==='expanded'?expandedProjection:copy?trialProjection:projection}'
`;
}

export function compareResize({before,after,checkpoint,layouts,output}){
 check(typeof before==='string'&&before===after&&valid(checkpoint));
 const fields=before.split(' ');
 check(fields.length===7&&fields.slice(0,4).join(' ')==='17.5.1.6 0.0.25 nominal Standalone'&&fields.slice(4).every(valid));
 check(Array.isArray(layouts)&&layouts.length===2&&valid(layouts[0])&&layouts[0]===layouts[1]);
 check(typeof output==='string');
 const values=output.split('\n');
 check(values.length===4&&values.every(valid)&&new Set(values).size===4&&values[0]===fields[4]);
 const [,full,partial,layout]=values;
 fields[4]=full;
 return {purpose:'resize-trace',status:'HOLD',modules:'apm,ltm',
  rawMatched:sha(before)===checkpoint,fullAfterDiskAdjustmentMatched:sha(fields.join(' '))===checkpoint,
  historicalLayouts:2,sizeOnlyLayoutMatched:partial===layouts[0],bothFieldsLayoutMatched:layout===layouts[0],
  omittedProtectedLinesInLayout:1,softwareUpdateStanzas:0,
  keyUsabilityVerified:false,rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}
