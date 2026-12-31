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

// On the measured VE the root recursive listing omits application templates.
// Bind it unchanged and separately pin the entire template namespace before
// the merge. No interpretation of other templates or their Tcl is required.
const projector=String.raw`
import hashlib,sys
def need(ok):
 if not ok: sys.exit(1)
mode,baseline=sys.argv[1:]
need(mode in ("root","before","local","owned"))
target=b"""sys application template qa_template {
    actions {
        definition {
            html-help {
            }
            implementation {
                return
            }
            macro {
            }
            presentation {
            }
            role-acl none
            run-as none
        }
    }
    description qa
    ignore-verification false
    partition Common
    prerequisite-errors none
    requires-bigip-version-max none
    requires-bigip-version-min none
    requires-modules none
    signing-key none
    tmpl-checksum none
    tmpl-signature none
    total-signing-status not-all-signed
    verification-status none
}
"""
stream=getattr(sys.stdin,"buffer",sys.stdin)
if mode=="local":
 need(stream.read(len(target)+1)==target)
 sys.exit(0)
target=target.replace(b"template qa_template",b"template Common/qa_template")
header=target.split(b"\n",1)[0]+b"\n"
rest=hashlib.sha256()
found=False
size=lines=0
last=None
while True:
 line=stream.readline(65537)
 if not line: break
 size+=len(line)
 lines+=1
 need(size<=33554432 and lines<=500000 and len(line)<=65536)
 need(line.endswith(b"\n") and b"\x00" not in line)
 if mode=="owned" and line==header:
  need(not found)
  tail=target[len(header):]
  need(stream.read(len(tail))==tail)
  found=True
  continue
 need(b"qa_template" not in line.lower())
 if last is None and mode!="root": need(line.startswith(b"sys application template "))
 last=line
 rest.update(line)
need(last and found==(mode=="owned"))
if mode!="root": need(last==b"}\n" or last.endswith(b" { }\n"))
if mode=="before": sys.stdout.write(rest.hexdigest())
else: need(rest.hexdigest()==baseline)
`;

export function templateInventory(){
 if(arguments.length||projector.includes("'"))throw Error('TEMPLATE_SCOPE');
 return `template_projection() (
 set +x
 set -o pipefail
 ulimit -c 0 || return 1
 unset LC_ALL
 [[ $# == 1 && "$object" = '${key}' && "$running" =~ ^[a-f0-9]{64}$ ]] || return 1
 local query baseline=$running
 case "$1" in
  root) query='cd /; list recursive' ;;
  local) query='cd /Common; list sys application template qa_template' ;;
  before|owned)
   query='cd /; list sys application template recursive'
   if [[ $1 == owned ]]; then
    baseline=\${template_scoped_base:-}
    [[ $baseline =~ ^[a-f0-9]{64}$ ]] || return 1
   fi ;;
  *) return 1 ;;
 esac
 tmsh -q -c "$query" </dev/null 2>&1 | /usr/bin/python -E -S -B -c '${projector}' "$1" "$baseline" 2>/dev/null
)
empty_objects(){
 local scoped_digest
 [[ $# == 0 ]] && template_projection root &&
  scoped_digest=$(template_projection before) && [[ $scoped_digest =~ ^[a-f0-9]{64}$ ]] || return 1
 if [[ -n \${template_scoped_base:-} ]]; then
  [[ "$template_scoped_base" == "$scoped_digest" ]] || return 1
 else
  template_scoped_base=$scoped_digest
 fi
}
retained_object(){ [[ $# == 0 ]] && template_projection local; }
owned(){ [[ $# == 0 ]] && retained_object && template_projection owned && template_projection root; }`;
}
