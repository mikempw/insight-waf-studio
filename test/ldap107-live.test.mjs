// Synthetic only. No SSH, device, LDAP, credentials or deployment rights.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
import {ldapFixture107,ldapProgram107,ldapTarget107,ldapScope107} from './ldap107-live.mjs';
const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=s=>createHash('sha256').update(s).digest('hex');
const win=process.platform==='win32';
const bash=win?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
const python=win?'python':'python3';
const step='ldap-copy';
const refs=['asm,ltm','apm,ltm'].map((modules,i)=>({modules,name:'F5BIGIP'+(i+1),
 boot:hash('boot'+i),config:hash('cfg'+i),point:hash('pt'+i),saved:hash('saved'+i),running:hash('run'+i),target:hash('192.0.2.'+(i+1))}));
function copy(i){
 return {...refs[i],modules:'apm,ltm',running:hash('copy'+i),config:hash('cfg-copy'+i),boot:hash('boot-copy'+i),
  point:hash('pt-copy'+i),disposableCopy:true};
}
test('fixed APM/LTM copies only, never original disks, wrong grant, substituted target or extra command',()=>{
 for(const i of [0,1]){
  const side=String(i+1),ref=copy(i);
  const grant={scope:'workflow94',disposableCopies:false,deploymentEnabled:false,references:refs,moduleTrial:ref,
   wizardFixture:ldapScope107(side,step,ref)};
  const check=g=>ldapTarget107(g,side,step);
  assert.deepEqual(check(grant),ref);
  for(const mutate of [g=>g.deploymentEnabled=true,g=>g.disposableCopies=true,g=>g.cleanup=true,g=>g.scope='ha94',
   g=>g.wizardFixture=hash('offline'),g=>g.moduleTrial=refs[i],g=>g.moduleTrial.modules='asm,ltm',
   g=>g.moduleTrial.extra='command',g=>g.references.reverse()]){
   const g=structuredClone(grant);mutate(g);assert.throws(()=>check(g));
  }
  for(const key of ['boot','point','config','target']){
   const g=structuredClone(grant);g.moduleTrial[key]=refs[1-i][key];
   g.wizardFixture=ldapScope107(side,step,g.moduleTrial);
   assert.throws(()=>check(g));
  }
 }
});
const script=ldapProgram107(copy(0));
test('only a fixed guest merge and PTY-checked delete, routed through isolatedModule',{skip:!existsSync(bash)},()=>{
 const p=spawnSync(bash,['--noprofile','--norc','-n'],{input:script,encoding:'utf8'});
 assert.equal(p.status,0,p.stderr);
 assert.match(ldapFixture107(),/^[a-f0-9]{64}$/);
 assert.ok(script.includes('interactive_check "$remove"'));
 assert.ok(script.includes('guard_submission "$@" && send_line'));
 assert.ok(script.includes('guard_snapshot(){'));
 assert.doesNotMatch(script,/save sys config|modify sys provision|mktemp |ldapsearch|ldapwhoami|create apm aaa ldap/);
 const branch=read('rc94-attended.mjs').split("if(step==='ldap-copy'){")[1].split("if(step==='waf-signature'){")[0];
 assert.ok(branch.includes("['BEGIN','CREATE','REMOVE','RESTORED']"));
 assert.ok(branch.includes("isolatedModule(links[index],index,ref,'guard'"));
 assert.ok(branch.includes('result.authenticationVerified===false'));
 assert.doesNotMatch(branch,/password|admin-dn|@EPHEMERAL@/i);
});
const root='sys global-settings {\n    hostname example.invalid\n}\n';
const block='apm aaa ldap Common/qa_ldap {\n    address 192.0.2.22\n    admin-dn cn=reader,dc=example,dc=invalid\n'+
 '    admin-encrypted-password $M$fixture$'+('X'.repeat(24))+'\n    use-pool disabled\n}\n';
const local=block.replace('Common/','');
const projection=read('ldap107-read.py');
function project(view,mode,text){
 const r=spawnSync(python,['-I','-S','-B','-c',projection,view,mode,hash(root)],{input:text,encoding:'utf8',timeout:5000});
 assert.ifError(r.error);
 assert.equal(r.stderr,'');
 if(r.status===0)assert.match(r.stdout.trim(),/^[0-9a-f]{64} [0-9a-f]{64}$/);
 else assert.equal(r.stdout,'');
 return r.status===0;
}
test('no plaintext, unknown fields, duplicates, sibling edits or partial read can establish ownership',()=>{
 assert.ok(project('root','empty',root));
 assert.ok(project('root','owned',root+block));
 assert.ok(project('local','owned',local));
 assert.ok(project('namespace','owned',block));
 for(const text of [root,block,root+block+block,root+block+'net vlan Common/x { }\n',root+local,
  root+block.slice(0,-1),root+block.replace('disabled','enabled'),root+block.replace('192.0.2.22','192.0.2.23'),
  root+block.replace('reader','writer'),root+block.replace('$M$',''),root+block.replace('fixture$',''),root+block.replace('fixture$','extra$fixture$'),root+block.replace('fixture$','$'),root+block.replace('disabled','disabled\n    extra true')])
  assert.equal(project('root','owned',text),false);
 assert.equal(project('root','empty',root+block),false);
 assert.equal(project('namespace','empty',block),false);
});
test('synthetic helper never supplies bind data through diagnostics, argv, environment or controller files',()=>{
 const helper=read('ldap107-private.py');
 const stub=String.raw`
import sys,os,tempfile,subprocess,types,stat,mmap,ctypes
fault=sys.argv[1]
public=b"XY"
class Mem:
 def __init__(self,*a,**kw):self.live=b""
 def __enter__(self):return self
 def __exit__(self,*a):assert not self.live.strip(b"\0")
 def flush(self):assert not self.live.strip(b"\0")
 def __len__(self):return len(self.live)
 def __getitem__(self,k):return self.live
 def __setitem__(self,k,v):self.live=v
mmap.mmap=Mem
class File:
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def fileno(self):return 11
 def write(self,p):return len(p)
 def seek(self,n):pass
 def truncate(self,n):pass
 def flush(self):pass
 def read(self,n):return b"Filename x\nswap\n"
import builtins
builtins.open=lambda *a,**kw:File()
sys.modules["resource"]=types.SimpleNamespace(RLIMIT_CORE=0,setrlimit=lambda *a:None)
ctypes.CDLL=lambda _:types.SimpleNamespace(mlockall=lambda x:-1 if fault=="swap" else 0)
os.geteuid=lambda:0
os.getpid=lambda:123
os.fsync=lambda n:None
os.path.realpath=lambda p:"/shared/tmp" if fault!="disk" else "/other"
os.urandom=lambda n:b"Y"*n
File.name="/var/tmp/studio-ldap-synthetic.conf"
tempfile.NamedTemporaryFile=lambda **k:File()
os.path.lexists=lambda _:fault=="apply-residue"
os.lstat=lambda name:types.SimpleNamespace(st_mode=stat.S_IFDIR|(0o1777 if name.endswith("tmp") else 0o755),st_uid=0) if name in ("/var","/shared","/shared/tmp","/var/tmp") else os.fstat(11)
os.fstat=lambda fd:types.SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0,st_nlink=1+int(fault=="linked"))
os.stat=lambda f:os.fstat(11)
os.path.samestat=lambda *a:True
subprocess.check_output=lambda *a,**kw:b"disk" if fault=="disk" else b"tmpfs"
n=0
def fake(args,**kw):
 global n
 n+=1
 path=File.name
 assert args==["tmsh","-q","load","sys","config"]+(["verify"] if n<3 else [])+["merge","file",path]
 assert "env" not in kw and "59"*24 not in str(args)
 def result(out,rc=0):return types.SimpleNamespace(stdout=out,returncode=rc)
 if n==1:return result(b"01071176:3: invalid\n",1)
 if n==2:
  if fault=="verify":return result(b"59"*24,1)
  return result(b"Validating configuration... "+path.encode())
 if fault=="apply-path":return result(b"Loading configuration... wrong")
 return result(b"error "+b"59"*24,1) if fault=="apply" else result(b"")
subprocess.run=fake
`;
 for(const fault of ['success','linked','swap','disk','verify','apply','apply-path','apply-residue']){
  const p=spawnSync(python,['-I','-S','-B','-c',stub+helper,fault],{input:'CREATE\n',encoding:'utf8',timeout:5000});
  assert.ifError(p.error);
  if(fault==='success')assert.equal(p.status,0);else assert.ok(Number.isInteger(p.status)&&p.status>0&&p.status<120,fault);
  assert.equal(p.stderr,'');
  assert.equal(p.stdout.replaceAll('\r',''),fault==='success'?'VALIDATED\nCOMMITTED\n':fault.startsWith('apply')?'VALIDATED\n':'');
 }
});

import {mkdtempSync,rmSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const stub=String.raw`
digest(){ command sha256sum | cut -c1-64; }
sha256sum(){
 [[ "$*" = '/config/bigip.conf /config/bigip_base.conf' ]] || return 1
 if [[ -e held && "$fault" = saved ]];then printf 'drift';else printf 'unchanged';fi
}
guard_snapshot(){ [[ $(snapshot) = "$expected" ]]; }
snapshot(){
 if [[ -e held ]];then printf '%s\n' "$after"
 else printf '%s\n' "$originalSnap";fi
}
sleep(){ [[ $1 = 2 || $1 = 15 ]]; }
timeout(){ [[ $1 = '-k' && $2 = 2 && $3 = 25 && $4 = tmsh ]] || return 1;shift 4;tmsh "$@"; }
tmsh(){
 case "$*" in
 '-q show sys mcp-state') echo full-config-load-succeed ;;
 '-q list cm device one-line') echo 'cm device Common/self { }' ;;
 '-q list sys provision level')
   printf 'sys provision apm {\n    level nominal\n}\nsys provision ltm {\n    level nominal\n}\n'
   if [[ $fault = malformed ]];then echo unknown;fi
   if [[ $fault = extra ]];then printf 'sys provision asm {\n    level nominal\n}\n';fi ;;
 '-q -c cd /Common; list apm aaa ldap')
   if [[ -e held || $fault = collision ]];then printf '%s' "$direct";fi ;;
 '-q -c cd /; list apm aaa ldap recursive')
   if [[ -e held && $fault != partial ]];then printf '%s' "$obj";fi ;;
 '-q -c cd /; list recursive')
   printf '%s' "$raw"
   if [[ -e held ]];then printf '%s' "$obj";fi
   if [[ -e held && $fault = drift ]];then printf 'sys feature extra { }\n';fi
   if [[ -e removed && $fault = residue ]];then printf '%s' "$obj";fi ;;
 *) return 1 ;;
 esac
}
fake(){
 echo VALIDATED
 IFS= read -r -t 10 verb && [[ $verb = CREATE ]] || return 1
 : >held
 echo COMMITTED
}
interactive_check(){
 [[ "$1" = 'delete apm aaa ldap /Common/qa_ldap' ]] || return 1
 if [[ "$fault" = inverse ]];then echo INCONCLUSIVE;else echo CLEAN;fi
}
commit_ldap(){
 if [[ "$fault" = late ]];then : >removed;rm -- held;fi
 guard_submission "$@" || return 1
 rm -- held || return 1
 : >removed
 echo CLEAN
}
`;
test('mock guest creates only on permit and verifies full deletion, withholding a receipt for any uncertain peer or inverse',
 {skip:!existsSync(bash)},()=>{
 const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
 const shell=read('ldap107-live.sh').replace('timeout -k 2 140 python3 -I -S -B -c @HELPER@','fake')
  .replace('@PROJECT@',()=>quote(projection)).replace('python3 -I -S -B -c',python+' -I -S -B -c');
 const snap=raw=>'17.5.1.6 0.0.25 nominal Standalone '+hash(raw)+' '+hash('ltm')+' '+hash('net');
 const go=(fault,status,markers,commands='CREATE\nREMOVE')=>{
  const cwd=mkdtempSync(join(tmpdir(),'studio107-ldap-test-'));
  try{
   const fields={fault,direct:local,obj:block,raw:root,originalSnap:snap(root),after:snap(root+block),running:hash(root),
    saved:hash('unchanged'),commands};
   const values=Object.entries(fields).map(([k,v])=>k+'='+quote(v));
   const input=[...values,stub,'(',shell,') <<< "$commands"',''].join('\n');
   const r=spawnSync(bash,['--noprofile','--norc'],{input,cwd,encoding:'utf8',timeout:45000,windowsHide:true});
   assert.ifError(r.error);
   assert.equal(r.status,status,fault);
   assert.equal(r.stderr,'');
   assert.deepEqual(readdirSync(cwd),markers);
   assert.doesNotMatch(r.stdout,/password|qa_ldap|admin-dn|\$M\$|reader|XXXXXXXX/i);
   if(!status)assert.equal(r.stdout,'READY CREATE\nREADBACK\nINVERSE CLEAN\nREADY REMOVE\nRESTORED\n');
   else assert.doesNotMatch(r.stdout,/RESTORED/);
  }finally{rmSync(cwd,{recursive:true,force:true})}
 };
 go('',0,['removed']);
 for(const fault of ['extra','collision','malformed'])go(fault,82,[]);
 go('missing',86,[],'SKIP');
 for(const fault of ['partial','drift','saved'])go(fault,88,['held']);
 go('inverse',89,['held']);
 go('deny',90,['held'],'CREATE\nNO');
 go('late',91,['removed']);
 go('residue',92,['removed']);
});
