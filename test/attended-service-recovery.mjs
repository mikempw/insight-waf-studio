// Recovery of the first attended monitor trial only. The original operator
// receipts remain unchanged. A successful cleanup never qualifies a plan.
import {DatabaseSync} from 'node:sqlite';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import assert from 'node:assert/strict';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {controllerUndo} from './rc49-service.mjs';
import {trialHttp} from './rc50-journal.mjs';

const fixed=[
 ['create ltm node /Common/studio_trial_node address 192.0.2.167',
 'create ltm pool /Common/studio_trial_pool members add { /Common/studio_trial_node:18081 { } }',
 'create ltm virtual /Common/studio_trial_vip destination /Common/198.18.77.6:18081 ip-protocol tcp pool /Common/studio_trial_pool profiles add { /Common/tcp { } }'],
 ['modify ltm pool /Common/studio_trial_pool monitor /Common/tcp',
 'modify ltm node /Common/studio_trial_node connection-limit 100',
 'modify ltm virtual /Common/studio_trial_vip pool /Common/qa_origin']
];
const inverses=[
 ['delete ltm virtual /Common/studio_trial_vip','delete ltm pool /Common/studio_trial_pool','delete ltm node /Common/studio_trial_node'],
 ['modify ltm node /Common/studio_trial_node connection-limit 0','modify ltm pool /Common/studio_trial_pool monitor none','modify ltm virtual /Common/studio_trial_vip pool /Common/studio_trial_pool']
];
const file=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const snap=s=>/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(s);
const requireState=ok=>{if(!ok)throw Error('RECOVERY_HOLD')};
export function serviceRecoveryProgram(rows,ref,dirty){
 requireState(rows.length===2&&ref.name==='F5BIGIP1'&&ref.modules==='asm,ltm'&&[ref.running,dirty,ref.saved,ref.boot,ref.target].every(hex)&&dirty!==ref.running);
 const [base,edit]=rows.map((row,i)=>{
  const p=JSON.parse(row.plan);
  requireState(row.target===ref.target&&p.kind==='wizard-v1'&&p.format===2&&p.actor===hash('attended')&&p.target===ref.target&&p.boot===ref.boot);
  requireState(hex(row.id)&&row.previous===(i?rows[0].id:null)&&row.stage===(i?'RETAINED':'COVERED'));
  requireState(p.change===fixed[i].join('\n')&&p.undo===inverses[i].join('\n')&&snap(p.changed)&&snap(p.original)&&p.changed!==p.original);
  return p;
 });
 requireState(edit.original===base.changed&&base.untouched===base.original.split(' ')[4]&&hex(base.untouched));
 const undo=[...inverses[1],...inverses[0],...controllerUndo];
 assert.equal(undo.length,14);
 return ['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  file('../lib/live-guard.sh'),file('../lib/plan-times.sh'),
  ...['probe','interactive','transport-probe'].map(f=>file('../offline/src/'+f+'.sh')),
  submitProgram().replace('(( $# == 1 ))','(( $# == 14 ))'),
  'remove=('+undo.map(s=>"'"+s+"'").join(' ')+')',
  '(', 'format=1', 'keys="ltm node /Common/studio_trial_node|ltm pool /Common/studio_trial_pool|ltm virtual /Common/studio_trial_vip|ltm virtual-address /Common/198.18.77.6"',
  file('../lib/plan-guest.sh').split('expected=$first')[0],
  'test "$boot" = '+ref.boot+' || exit 81',
  'stable_target='+edit.changed.split(' ')[4],
  'original='+ref.running,'dirty='+dirty,'saved='+ref.saved,'untouched='+base.untouched,
  `# Require the exact journal post-image after reverting only the single
# observed checking -> down transition. Require both HTTP backends up.
proof(){
 local listing checkPost checkDirty
 listing=$(tmsh -q -c 'cd /; list recursive') || return 1
 checkPost=$(printf '%s\\n' "$listing" | awk '
 /^ltm pool Common\\/studio_trial_pool / {trial=1}
 trial && $1=="state" && $2=="down"{sub(/down$/,"checking");n++}
 /^}/{trial=0}
 {print}
 END {if(n!=1)exit 1}' | stable_virtual_time | digest) || return 1
 checkDirty=$(printf '%s\\n' "$listing" | awk '
 /^ltm pool Common\\/qa_origin / {qa=1}
 qa && $1=="state" && $2=="up"{sub(/up$/,"down");n++}
 /^}/{qa=0}
 {print}
 END {if(n!=2)exit 1}' | digest) || return 1
 [[ "$checkPost" = "$stable_target" && "$checkDirty" = "$dirty" ]] &&
 [[ $(sha256sum /config/bigip.conf /config/bigip_base.conf|digest) = "$saved" ]]
}
for i in {1..30};do proof && break;sleep 1;done
proof || exit 82
expected=$(snapshot) && guard_submission && batch "\${remove[@]}" && guard_submission && proof || exit 83
echo READY
IFS= read -r -u 3 -t 85 verb && [[ $verb = CLEANUP ]] && proof && guard_submission || exit 84
result=$(commit_priority "\${remove[@]}") && [[ $result = CLEAN ]] || exit 85
expected=$(snapshot) && [[ $(awk '{print $5}' <<< "$expected") = "$original" ]] && guard_submission || exit 86
echo RESTORED
)`].join('\n');
}
export async function serviceRecovery(guest,client,confirm,grant,root){
 const {journal,dirty}=grant.cleanup;
 requireState(hex(journal)&&grant.cleanup.side==='1');
 const path=root+'/trial-'+journal+'-wizard-service1.sqlite';
 const stat=lstatSync(path);
 requireState(realpathSync(path)===path&&stat.isFile()&&stat.nlink===1&&stat.uid===process.getuid()&&(stat.mode&0o777)===0o600);
 const db=new DatabaseSync(path,{readOnly:true});
 try{
  const read=()=>db.prepare('SELECT c.*, p.previous FROM changes c INNER JOIN previous_plan p ON c.id=p.id ORDER BY c.rowid').all();
  const script=serviceRecoveryProgram(read(),grant.references[0],dirty);
  await confirm();
  const child=openGuest(guest,script),closed=once(child,'close');
  const out=createInterface({input:child.stdout})[Symbol.asyncIterator]();
  try{
   requireState((await out.next()).value?.startsWith('PTY '));
   requireState((await out.next()).value==='READY');
   await confirm();
   requireState(trialHttp(client)==='A'.repeat(16));
   requireState(script===serviceRecoveryProgram(read(),grant.references[0],dirty));
   await confirm();
   child.stdin.end('CLEANUP\n');
   requireState((await out.next()).value==='RESTORED'&&(await closed)[0]===0);
  }finally{child.stdin.end();const [code]=await closed;if(code)console.error('Recovery exit',code)}
 }finally{db.close()}
 return {result:'OBSERVED',cleanup:true,status:'CLEANUP_ONLY',productionApproved:false};
}
