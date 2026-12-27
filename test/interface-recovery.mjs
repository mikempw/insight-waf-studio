// Only inside the original isolated wizard-interface reservation. A lost
// commit acknowledgement does not authorize marking the receipt RETAINED.
import {DatabaseSync} from 'node:sqlite';
import {once} from 'node:events';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {createInterface} from 'node:readline';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {localCall} from '../lib/studio-mcp.mjs';
import {planTools} from '../lib/plan-tools.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {interfaceBatch} from './wizard-network-qualification.mjs';

const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=ok=>{if(!ok)throw Error('Interface recovery unconfirmed')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const snapshot=/^17\.5\.1\.6 0\.0\.25 (?:nominal|minimum|dedicated) Standalone(?: [0-9a-f]{64}){3}$/;
const inverse='delete net vlan /Common/studio_trial_interface';

// Only these complete blocks can be removed from the raw digest. In
// particular a nonempty FDB or another port must not be hidden by other().
export const projectInterface=String.raw`awk '
 function reject(){bad=1;exit 1}
 fdb {if($0!="}")reject(); fdb=0;next}
 /^net fdb vlan Common\/studio_trial_interface / {
  if(vlan || fdbCount++)reject()
  if($0=="net fdb vlan Common/studio_trial_interface {")fdb=1
  else if($0!="net fdb vlan Common/studio_trial_interface { }")reject()
  next
 }
 /^net vlan / {
  if($0!="net vlan Common/studio_trial_interface {" || count++)reject()
  vlan=1;next
 }
 vlan {
  if(port){
   if(port==1 && $0=="        1.1 {")port=2
   else if(port==2 && $0=="            untagged")port=3
   else if(port==3 && $0=="        }")port=4
   else if(port==4 && $0=="    }")port=0
   else reject()
   next
  }
  if($0=="}"){vlan=0;next}
  if(seen[$1]++)reject()
  if($0=="    interfaces {")port=1
  else if($0=="    dag-adjustment none" || $0=="    fwd-mode l3")next
  else if($0 ~ /^    if-index [1-9][0-9]*$/ && $2+0<=2147483647)next
  else if($0 ~ /^    tag [1-9][0-9]*$/ && $2+0<=4094)next
  else reject()
  next
 }
 {print}
 END {if(bad || count!=1 || fdb || vlan || port || seen["interfaces"]!=1 || seen["tag"]!=1)exit 1}
'`;

export function recoveryScript(ref,row){
 const p=JSON.parse(row.plan);
 check([row.id,ref.running,ref.boot,ref.saved,ref.target,p.baseline].every(hex));
 check(ref.modules===({F5BIGIP1:'asm,ltm',F5BIGIP2:'apm,ltm'})[ref.name]&&typeof ref.modules==='string');
 check(['DISPATCHING','RETAINED','RESTORING'].includes(row.stage)&&row.target===ref.target&&
  p.target===ref.target&&p.boot===ref.boot&&p.actor===hash('attended')&&p.kind==='wizard-v1'&&p.format===2);
 check(p.change===interfaceBatch&&p.change==='create net vlan /Common/studio_trial_interface interfaces add { 1.1 { untagged } }'&&p.undo===inverse);
 check(snapshot.test(p.original)&&p.original.split(' ')[4]===ref.running&&p.untouched===ref.running);
 if(row.stage!=='DISPATCHING'||'changed' in p||'after' in p)
  check(snapshot.test(p.changed)&&p.changed!==p.original&&hex(p.after));
 // The empty baseline has no virtuals. Compare raw bytes everywhere.
 return ['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  read('../lib/live-guard.sh'),read('../lib/plan-domain.sh'),read('../lib/plan-interface.sh'),read('../lib/plan-media.sh'),read('../offline/src/probe.sh'),
  read('../offline/src/interactive.sh'),read('../offline/src/transport-probe.sh'),submitProgram(),
  '(',`original='${p.original}'
expected=$first
keys='net vlan /Common/studio_trial_interface|net fdb vlan /Common/studio_trial_interface'
undo='${inverse}'
exec 3<&0 </dev/null
unset LC_ALL
[[ $mode = PTY && $boot = ${ref.boot} ]] || exit 81
same(){
 local now saved modules
 now=$(snapshot) && [[ $now = "$1" ]] &&
 saved=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ $saved = ${ref.saved} ]] &&
 modules=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) &&
 [[ $modules = '${ref.modules}' ]]
}
inventory_digest(){
 { scoped_ltm && tmsh -q -c 'cd /; list net vlan recursive' &&
   tmsh -q -c 'cd /; list net route-domain recursive; list net self recursive; list net route recursive'; } | digest
}
guard_submission || exit 82
if [[ $first != "$original" ]]; then
 read -r v b l s all scoped net <<< "$first"
 [[ "$v $b $l $s" = '${p.original.split(' ').slice(0,4).join(' ')}' && $scoped = ${p.original.split(' ')[5]} &&
    $all != ${ref.running} && $net != ${p.original.split(' ')[6]} ]] || exit 83
 ${p.changed?`[[ $first = '${p.changed}' ]] && after=$(inventory_digest) && [[ $after = ${p.after} ]] || exit 84`:''}
 if ! projected=$(tmsh -q -c 'cd /; list recursive' | studio_domain_listing changed "$keys" | ${projectInterface} | digest) || [[ $projected != ${ref.running} ]];then
  interface_refs=/Common/studio_trial_interface,1.1
  action=rollback
  scoped_vlans >/dev/null || exit 85
  projected=$(tmsh -q -c 'cd /; list recursive' | studio_domain_listing changed "$keys" |
   studio_media_listing "$interface_refs" | studio_interface_listing "$interface_refs" 0 | ${projectInterface} | digest) || exit 85
 fi
 [[ $projected = ${ref.running} ]] && guard_submission || exit 86
 result=$(interactive_check "$undo") && [[ $result = CLEAN ]] && guard_submission || exit 87
 echo READY
 IFS= read -r -u 3 -t 30 verb && [[ $verb = RESTORE ]] && guard_submission || exit 88
 result=$(commit_priority "$undo") && [[ $result = CLEAN ]] || exit 89
 expected=$original
 for i in {1..15};do same "$original" && break;sleep 1;done
fi
guard_submission && base=$(inventory_digest) && [[ $base = ${p.baseline} ]] && guard_submission || exit 90
echo CLEAN
)`].join('\n');
}

export async function interfaceRecovery(guest,confirm,ref,path){
 const original=lstatSync(path,{bigint:true});
 check(original.isFile()&&original.nlink===1n&&original.uid===BigInt(process.getuid())&&
  (original.mode&0o777n)===0o600n&&realpathSync(path)===path);
 const db=new DatabaseSync(path,{readOnly:true});
 try{
  db.exec('PRAGMA trusted_schema=OFF');
  const readRow=()=>{
   const now=lstatSync(path,{bigint:true});
   check(['dev','ino','mode','uid','nlink','ctimeNs'].every(k=>now[k]===original[k]));
   const rows=db.prepare('SELECT * FROM changes').all();
   check(rows.length===1&&db.prepare('SELECT previous FROM previous_plan WHERE id=?').get(rows[0].id)?.previous===null);
   return rows[0];
  };
  const row=readRow(),script=recoveryScript(ref,row);
  const authorize=async()=>{await confirm();check(JSON.stringify(readRow())===JSON.stringify(row))};
  const result=await localCall(planTools.rollback,{receipt:row.id},async({receipt})=>{
   check(receipt===row.id);
   await authorize();
   const child=openGuest(guest,script),closed=once(child,'close');
   const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
   const next=async()=>(await lines.next()).value;
   try{
    const first=await next();
    check(first?.startsWith('PTY ')&&snapshot.test(first.slice(4)));
    let status=await next();
    if(status==='READY'){
     await authorize();
     child.stdin.write('RESTORE\n');
     status=await next();
    }
    check(status==='CLEAN'&&(await lines.next()).done&&(await closed)[0]===0);
    await authorize();
    return {clean:true};
   }finally{child.stdin.end();const [code]=await closed;if(code)console.error('Interface cleanup hold',code)}
  });
  check(result?.clean===true);
  return true;
 }finally{db.close()}
}
