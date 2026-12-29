// Read-only diagnostic for the same reserved copy after a failed
// lifecycle check. The output cannot authorize removal or release a hold.
import {cacheVectors} from './cache107.mjs';
import {trialProfile} from './profile107.mjs';

const check=ok=>{if(!ok)throw Error('CACHE_DIAGNOSTIC_UNCONFIRMED')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
// Explicitly pin the names discovered in rc30-topics.json. An unknown
// appliance field, a nested property or a field value is never returned.
const common=['answer-default-zones','app-service','description','local-zones','msg-cache-size',
 'response-policy-zones','rrset-cache-size','rrset-rotate'];
const resolver=[...common,'allowed-query-time','forward-zones','max-concurrent-queries','max-concurrent-tcp',
 'max-concurrent-udp','nameserver-cache-count','nameserver-ttl','nameserver-min-rtt','randomize-query-name-case',
 'prefetch','outbound-msg-retry','root-hints','route-domain','unwanted-query-reply-threshold',
 'use-ipv4','use-ipv6','use-tcp','use-udp'].sort();
function fixture(family){
 check(family==='cache'||family==='resolver');
 const type=family==='cache'?'transparent':'resolver';
 const key='ltm dns cache '+type+' /Common/studio_'+family;
 const [,forward,inverse]=cacheVectors('empty').find(([id])=>id===family+'-exact');
 check(forward.length===1&&inverse.length===1&&forward[0]==='create '+key+' description Regional'&&
  inverse[0]==='delete '+key);
 return {key,fields:family==='cache'?common:resolver};
}

// Keep bytes on the guest. Hash the original byte stream outside the
// target, preserving order, spacing, quoting and line endings exactly.
// Never infer the end of a stanza from a brace inside quoted content.
const projector=String.raw`
import hashlib,re,sys
def require(ok):
 if not ok: sys.exit(1)
def project(stream,target,fields,baseline):
 headers=(target,target.replace(b" /Common/",b" Common/"))
 total=count=depth=0
 found=inside=quoted=matched=False
 rest=hashlib.sha256()
 seen=set()
 tokens=re.compile(br'\\.|["{}]')
 while True:
  line=stream.readline(65537)
  if not line: break
  total+=len(line)
  count+=1
  require(total<=33554432 and count<=500000 and len(line)<=65536)
  require(line.endswith(b"\n") and not re.search(br"[\x00-\x08\x0b-\x1f\x7f]",line))
  if not depth:
   header=re.match(br"^([a-z][a-z0-9-]* [a-z][a-z0-9-]*(?: [^{}\t\n]+)?) \{( \})?\n\Z",line)
   require(header and len(line)<=2048 and not quoted)
   key=header.group(1)
   require(key.count(b'"')%2==0)
   inside=key in headers
   if inside:
    require(not found)
    found=True
   else:
    require(key.lower() not in (headers[0].lower(),headers[1].lower()))
    rest.update(line)
   if not header.group(2): depth=1
   continue
  if not inside: rest.update(line)
  if depth==1 and not quoted:
   if line==b"}\n":
    depth=0
    continue
   if inside:
    item=re.match(br"^    ([A-Za-z][A-Za-z0-9_.-]*)[ \t]+(.+)\n\Z",line)
    require(item)
    name=item.group(1)
    if name in fields:
     require(name not in seen)
     seen.add(name)
     if name==b"description":
      matched=item.group(2) in (b"Regional",b'"Regional"')
  for token in tokens.finditer(line):
   value=token.group(0)
   if value==b'"': quoted=not quoted
   elif not quoted and value==b"{": depth+=1
   elif not quoted and value==b"}": depth-=1
   require(0<depth<=256)
 require(found and not quoted and not depth)
 flags=[str(int(matched)),str(int(rest.hexdigest()==baseline))]
 return " ".join(flags+[x.decode("ascii") for x in fields if x in seen])
`;

export function cacheDiagnosticProgram(ref,family){
 check(arguments.length===2&&ref?.disposableCopy===true&&ref.modules===trialProfile&&trialProfile==='apm,asm,ltm'&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&[ref.boot,ref.running,ref.saved,ref.target,ref.config,ref.point].every(hex));
 const {key,fields}=fixture(family);
 const source=projector+'\nstream=getattr(sys.stdin,"buffer",sys.stdin)\n'+
  'print(project(stream,b"'+key+'",[x.encode("ascii") for x in '+JSON.stringify(fields)+'],"'+ref.running+'"))';
 return [
  'set +x','exec 2>/dev/null','set -eo pipefail','ulimit -c 0','export LC_ALL=C',
  'same_copy(){',
  ' local boot saved',
  ' boot=$(sha256sum /proc/sys/kernel/random/boot_id | cut -c1-64) &&',
  ' saved=$(sha256sum /config/bigip.conf /config/bigip_base.conf | sha256sum | cut -c1-64) &&',
  ' [[ "$boot" = '+ref.boot+' && "$saved" = '+ref.saved+' ]]',
  '}',
  'same_copy || exit 71',
  "result=$(timeout -k 1 30 tmsh -q -c 'cd /; list recursive' </dev/null | /usr/bin/python -E -S -B -c "+quote(source)+') || exit 72',
  'same_copy || exit 73',
  'printf "CACHE107 '+family+' %s\\n" "$result"'
 ].join('\n');
}

export function parseCacheDiagnostic(family,line){
 check(arguments.length===2&&typeof line==='string'&&line.length<=600&&/^[A-Za-z0-9 -]+$/.test(line));
 const {fields:allowed}=fixture(family);
 const [tag,id,description,remainder,...fields]=line.split(' ');
 check(tag==='CACHE107'&&id===family&&['0','1'].includes(description)&&['0','1'].includes(remainder));
 let last=-1;
 for(const field of fields){
  const index=allowed.indexOf(field);
  check(index>last);
  last=index;
 }
 check(description==='0'||fields.includes('description'));
 return {fields,descriptionMatches:description==='1',remainderMatches:remainder==='1'};
}
