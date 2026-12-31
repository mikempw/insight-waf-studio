// Synthetic only. No SSH, device, LDAP, credentials or deployment rights.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=s=>createHash('sha256').update(s).digest('hex');
const win=process.platform==='win32';
const bash=win?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
const python=win?'python':'python3';
const root='sys global-settings {\n    hostname example.invalid\n}\n';
const block='apm aaa ldap Common/qa_ldap {\n    address 192.0.2.22\n    admin-dn cn=reader,dc=example,dc=invalid\n'+
 '    admin-encrypted-password $M$fixture$'+('X'.repeat(24))+'\n    use-pool disabled\n}\n';
const local=block.replace('Common/','');
const projection=read('../lib/ldap107-read.py');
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
find(){ [[ "$fault" != spool ]] || echo "leftover"; }
tmsh(){
 case "$*" in
 '-q -c cd /; list net vlan recursive; list net self recursive; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive')
   if [[ $fault = network ]];then echo extra;fi ;;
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
echo(){
 if [[ $fault = lost-applied && $* = APPLIED* ]];then return 1;fi
 builtin echo "$@"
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
test('private guest independently restores an anchored retained session and blocks drift, ambiguity or a residual spool',
 {skip:!existsSync(bash)},()=>{
 const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
 const shell=read('../lib/ldap107-guest.sh').replace('timeout -k 2 140 python3 -I -S -B -c @HELPER@','fake')
  .replace('timeout -k 2 140 python3 -I -S -B -c @REVIEW@','echo VALIDATED')
  .replace('@PROJECT@',()=>quote(projection)).replace('python3 -I -S -B -c',python+' -I -S -B -c');
 const snap=raw=>'17.5.1.6 0.0.25 nominal Standalone '+hash(raw)+' '+hash('ltm')+' '+hash('net');
 const go=(fault,action,status,markers,commands,ok)=>{
  const cwd=mkdtempSync(join(tmpdir(),'ldap107-guest-'));
  try{
   const rollback=action==='rollback';
   const fields={action,fault,mode:'PTY',direct:local,obj:block,raw:root,originalSnap:snap(root),after:snap(root+block),
    boot:hash('boot'),approved_boot:hash('boot'),original:snap(root),changed:snap(root+block),
    remove:'delete apm aaa ldap /Common/qa_ldap',identity:fault==='identity'?hash('other'):hash(hash(local)+hash(block)+hash(root+block)),
    first:snap(rollback?root+block:root),saved:hash('unchanged'),commands};
   const values=Object.entries(fields).map(([k,v])=>k+'='+quote(v));
   const input=[...values,stub,rollback?': >held':'','(',shell,') <<< "$commands"',''].join('\n');
   const r=spawnSync(bash,['--noprofile','--norc'],{input,cwd,encoding:'utf8',timeout:60000,windowsHide:true});
   assert.ifError(r.error);assert.equal(r.status,status,action+' '+fault+' '+r.stdout.slice(-100));
   assert.equal(r.stderr,'');assert.deepEqual(readdirSync(cwd),markers);
   assert.doesNotMatch(r.stdout,/password|qa_ldap|admin-dn|\$M\$|reader|XXXXXXXX/i);
   if(ok)assert.ok(r.stdout.endsWith(ok+'\n'));else assert.doesNotMatch(r.stdout,/RESTORED|RETAINED|CLOSED/);
  }finally{rmSync(cwd,{recursive:true,force:true})}
 };
 go('','inspect',0,[],'','CLOSED');
 go('','review',0,[],'CLOSE','CLOSED');
 go('','deploy',0,['held'],'APPLY\nRETAIN','RETAINED');
 go('','rollback',0,['removed'],'RESTORE\nCONFIRM','RESTORED');
 go('','deploy',0,['removed'],'APPLY\nRESTORE\nCONFIRM','RESTORED');
 go('lost-applied','deploy',82,['removed'],'APPLY');
 go('','deploy',84,['removed'],'APPLY');
 go('spool','deploy',72,[],'APPLY');
 for(const f of ['collision','extra','network'])go(f,'deploy',74,[],'APPLY');
 go('','deploy',78,[],'WRONG');
 for(const f of ['drift','saved','partial','identity','inverse'])go(f,'rollback',73,['held'],'RESTORE\nCONFIRM');
 go('residue','rollback',86,['removed'],'RESTORE\nCONFIRM');
 go('late','rollback',86,['removed'],'RESTORE\nCONFIRM');
});
