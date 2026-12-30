// Local comparison only. File validation covered one fixed, detached template.
// No live readback shape, generated application or committed undo is qualified.
import {createHash} from 'node:crypto';

const key='sys application template /Common/qa_template';
export const fixedTemplate107=key+' { description qa actions { definition { implementation { return } } } }\n';
const inverse='delete '+key;
const digest=s=>createHash('sha256').update(s).digest('hex');
function check(ok,code='TEMPLATE_INVENTORY'){
 if(!ok)throw Error(code);
}

// A sanitized one-line projection of provision levels and application objects.
// It must be supplied in full by the caller. Reject unmodeled templates,
// services with bindings or variables, and references to the candidate.
// Preserve sibling bytes and never tokenize, evaluate or rewrite Tcl.
function inventory(snapshot,owned){
 check(snapshot&&Object.getPrototypeOf(snapshot)===Object.prototype&&Reflect.ownKeys(snapshot).length===3&&
  ['version','build','inventory'].every(k=>Object.hasOwn(snapshot,k)));
 const {version,build,inventory:raw}=snapshot;
 check(version==='17.5.1.6'&&build==='0.0.25','TEMPLATE_VERSION');
 check(typeof raw==='string'&&raw.length>0&&raw.length<=65536&&raw.endsWith('\n')&&!/[^ -~\n]/.test(raw));
 const levels=new Map(),services=new Set(),siblings=[];
 let found=false;
 for(const line of raw.slice(0,-1).split('\n')){
  check(line.length>0&&line.length<=256);
  if(line.startsWith('sys application template ')){
   check(owned&&!found,'TEMPLATE_CONFLICT');
   check(line+'\n'===fixedTemplate107||line+'\n'===fixedTemplate107.replace(' /Common/',' Common/'),'TEMPLATE_READBACK');
   found=true;
   continue;
  }
  check(!/qa_template/i.test(line),'TEMPLATE_REFERENCE');
  const provision=/^sys provision ([a-z][a-z0-9-]{0,31}) \{ level (nominal|none) \}$/.exec(line);
  if(provision){
   check(!levels.has(provision[1]),'TEMPLATE_DUPLICATE');
   levels.set(provision[1],provision[2]);
  }else{
   const service=/^sys application service \/?Common\/([A-Za-z][A-Za-z0-9_-]{0,62}) \{ template none \}$/.exec(line);
   check(service,'TEMPLATE_DEPENDENCY');
   const name=service[1].toLowerCase();
   check(!services.has(name),'TEMPLATE_DUPLICATE');
   services.add(name);
  }
  siblings.push(line);
 }
 const modules=[...levels.keys()].filter(k=>levels.get(k)==='nominal').sort().join(',');
 check(['asm,ltm','apm,ltm'].includes(modules),'TEMPLATE_PROVISIONING');
 check(found===owned,'TEMPLATE_READBACK');
 return {modules,withoutTemplate:siblings.join('\n')+'\n'};
}

export function templatePlan107(change,before){
 check(arguments.length===2&&change===fixedTemplate107,'TEMPLATE_PROPOSAL');
 const {modules,withoutTemplate:base}=inventory(before,false);
 const desired=base+change;
 check(inventory({version:'17.5.1.6',build:'0.0.25',inventory:desired},true).withoutTemplate===base,'TEMPLATE_ROLLBACK');
 return Object.freeze({modules,desired,merge:change,mergeHash:digest(change),baselineHash:digest(base),
  undo:inverse,decision:'REVIEW',applianceVerified:false,rollbackVerified:false,
  productionApproved:false,deploymentEnabled:false});
}

export function templateReadback107(change,before,post,undo){
 check(arguments.length===4&&undo===inverse,'TEMPLATE_INVERSE');
 const plan=templatePlan107(change,before);
 // The sole modeled delete removes exactly one matching declaration.
 const observed=inventory(post,true);
 check(digest(observed.withoutTemplate)===plan.baselineHash,'TEMPLATE_DRIFT');
 return true;
}

export function templateRestored107(change,before,restored,undo){
 check(arguments.length===4&&undo===inverse,'TEMPLATE_INVERSE');
 const plan=templatePlan107(change,before);
 check(digest(inventory(restored,false).withoutTemplate)===plan.baselineHash,'TEMPLATE_RESTORATION');
 return true;
}

// Read-only projection for the guest's Python 2.7 or 3. The caller binds the
// module profile, session and full root digest. Only the target may move or
// reformat. Never parse quoted text or nested data as a top-level template.
const projector=String.raw`
import hashlib,re,sys
def need(ok):
 if not ok: sys.exit(1)
mode,baseline=sys.argv[1:]
need(mode in ("before","local","owned"))
scoped=mode=="local"
name=b"qa_template" if scoped else b"Common/qa_template"
target=re.compile(br"^sys[ \t]+application[ \t]+template[ \t]+"+name+br"[ \t]+\{")
stream=getattr(sys.stdin,"buffer",sys.stdin)
rest=hashlib.sha256()
keys=set()
depth=size=lines=0
found=quoted=False
tokens=re.compile(br"\x5c.|[\x22{}]")
def line_bytes():
 global size,lines
 line=stream.readline(65537)
 if line:
  size+=len(line)
  lines+=1
  need(size<=33554432 and lines<=500000 and len(line)<=65536)
  need(line.endswith(b"\n") and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
 return line
while True:
 line=line_bytes()
 if not line: break
 match=target.match(line) if depth==0 else None
 if match:
  need(mode!="before" and not found and not quoted)
  body=line[match.end():]
  while body.count(b"}")<4:
   line=line_bytes()
   need(line and len(body)+len(line)<=2048)
   body+=line
  need(len(body)<=2048 and not re.search(br"[A-Za-z0-9_-]\{|\}[A-Za-z0-9_-]",body))
  # Permit whitespace around braces and the two possible top-level orders.
  # None of the accepted bodies has a second Tcl token, quote or escape.
  body=b" ".join(body.replace(b"{",b" { ").replace(b"}",b" } ").split())
  definition=b"actions { definition { implementation { return } } }"
  need(body in (b"description qa "+definition+b" }",definition+b" description qa }"))
  found=True
  continue
 need(not scoped and b"qa_template" not in line.lower())
 rest.update(line)
 if depth==0:
  header=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
  need(header and len(line)<=2048 and not quoted)
  key=header.group(1)
  need(key.count(b"\x22")%2==0 and key not in keys and len(keys)<100000)
  keys.add(key)
  if not header.group(2): depth=1
 elif not quoted and depth==1 and line==b"}\n":
  depth=0
 else:
  if not quoted and depth==1:
   need(line.startswith((b" ",b"\t")) or key.startswith(b"ltm rule "))
  for token in tokens.finditer(line):
   item=token.group()
   if item==b"\x22": quoted=not quoted
   elif not quoted and item in (b"{",b"}"):
    depth+=1 if item==b"{" else -1
    need(0<depth<=64)
need(not quoted and depth==0 and found==(mode!="before"))
if not scoped: need(keys and rest.hexdigest()==baseline)
`;

export function templateInventory(){
 if(arguments.length||projector.includes("'"))throw Error('TEMPLATE_SCOPE');
 return `template_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 1 && "$object" = '${key}' && "$running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query
 case "$1" in
  local) query='cd /Common; list sys application template qa_template' ;;
  before|owned) query='cd /; list recursive' ;;
  *) return 1 ;;
 esac
 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c '${projector}' "$1" "$running" 2>/dev/null
)
empty_objects(){ [[ $# == 0 ]] && template_projection before; }
retained_object(){ [[ $# == 0 ]] && template_projection local; }
owned(){ [[ $# == 0 ]] && retained_object && template_projection owned; }`;
}
