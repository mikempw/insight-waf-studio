// MCP lab tool only. Undo the fixed eight-object QA service if a scheduled
// update status transition interrupted the enclosing fixture before dispatch.
// The guarded transaction must restore the new raw, counter-inclusive baseline.
import {readFileSync} from 'node:fs';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {controllerUndo} from './rc49-service.mjs';
import {submitProgram} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {protectedFile} from '../lib/rc88-saved-config.mjs';
import {trialHttp} from './rc50-journal.mjs';

const check=ok=>{if(!ok)throw Error('FIXTURE_HOLD')};
const file=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
export function cleanupProgram(ref,{dirty,prior,journal,side},ntp=false,category=false,partition=false){
 check(typeof ntp==='boolean'&&typeof category==='boolean'&&typeof partition==='boolean'&&[ntp,category,partition].filter(Boolean).length<=1);
 const undo=partition?['delete auth partition qa_studio',...controllerUndo]:category?['delete sys url-db url-category /Common/qa_category',...controllerUndo]:ntp?['modify sys ntp servers none',...controllerUndo]:controllerUndo;
 const fixtureProof=partition?String.raw`
/^apm resource sandbox qa_studio\/citrix-client-package \{$/{
 if(getline<=0||$0!="    base-uri /qa_studio/public/citrix"||
 getline<=0||$0!="    description \"Sandbox for Citrix client package files\""||
 getline<=0||$0!="    partition qa_studio"||getline<=0||$0!="}")exit 1
 ca++;next
}
/^apm resource sandbox qa_studio\/hosted-content \{$/{
 if(getline<=0||$0!="    base-uri /qa_studio/public/share"||
 getline<=0||$0!="    description \"Sandbox for static contents\""||
 getline<=0||$0!="    partition qa_studio"||getline<=0||$0!="}")exit 1
 sh++;next
}
/^auth partition qa_studio \{ \}$/ {au++;next}
/^sys folder qa_studio \{$/ {
 if(getline<=0||$0!="    device-group none"||
 getline<=0||$0!="    inherited-devicegroup true"||
 getline<=0||$0!="    inherited-traffic-group true"||
 getline<=0||$0!="    traffic-group Common/traffic-group-1"||getline<=0||$0!="}")exit 1
 fo++;next
}
END{if(fo!=1||au!=1||ca!=1||sh!=1)exit 1}`:category?String.raw`
/^ltm classification category Common\/qa_category \{ \}$/ {ca++; next}
/^ltm classification url-category Common\/qa_category \{ \}$/ {url++;next}
/^sys url-db url-category Common\/qa_category \{$/ {
 if(getline<=0||$0!="    cat-id 0"||
  getline<=0||$0!="    cat-number 1920"||
  getline<=0||$0!="    display-name qa"||
  getline<=0||$0!="    f5-id 17020"||
  getline<=0||$0!="    is-custom true"||
  getline<=0||$0!="}")exit 1
 main++;next
}
END{if(ca!=1||url!=1||main!=1)exit 1}`:ntp?String.raw`
 /^sys ntp \{$/ {
   if (getline<=0 || $0!="    servers { 198.18.78.4 }" || getline<=0 || $0!="}") exit 1
   print "sys ntp { }"; nt++; next
 }
 END{if(nt!=1)exit 1}`:'';

 check((category||partition?side==='2'&&ref.name==='F5BIGIP2'&&ref.modules==='apm,ltm':
  side==='1'&&ref.name==='F5BIGIP1'&&ref.modules==='asm,ltm')&&
  [dirty,prior,journal,ref.running,ref.boot,ref.saved].every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x))&&
  (ntp||category||partition?dirty!==prior&&prior===ref.running:new Set([dirty,prior,ref.running]).size===3)&&controllerUndo.length===8);
 return ['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  file('../lib/live-guard.sh'),
  // Both isolated origins must finish the down-to-up transition
  // before the transport takes its two matching raw snapshots.
  // The previous disposable namespace may still have a cached ARP
  // entry. Wait for natural expiry, without flushing appliance state.
  `for i in {1..200};do
   healthy=$(tmsh -q list ltm pool /Common/qa_origin members | awk '$1=="state" && $2=="up" {n++} END{print n+0}') || exit 78
   [[ $healthy = 2 ]] && break
   sleep 1
  done
  [[ $healthy = 2 ]] || exit 78
  sleep 20`,...['probe','interactive','transport-probe'].map(f=>file('../offline/src/'+f+'.sh')),
  submitProgram().replace('(( $# == 1 ))','(( $# == '+undo.length+' ))'),
  'remove=('+undo.map(s=>"'"+s+"'").join(' ')+')',
  '(', 'format=1', 'keys=""',file('../lib/plan-guest.sh').split('expected=$first')[0],
  'test "$boot" = '+ref.boot+' || exit 81',
  'original='+ref.running,'dirty='+dirty,'saved='+ref.saved,'prior='+prior,
  `proof(){
 local listing observed project
 listing=$(tmsh -q -c 'cd /; list recursive') || return 1
 # The exact reserved dirty image includes both idle monitors down. Both
 # must come up on the isolated bridges. No other change is permitted.
 observed=$(printf '%s\\n' "$listing" | awk '
 /^ltm pool Common\\/qa_origin /{pool=1}
 pool && $1=="state" && $2=="up"{sub(/up$/,"down");n++}
 /^}/{pool=0}
 {print}
 END{if(n!=2)exit 1}' | digest) || return 1
 [[ "$observed" = "$dirty" ]] || return 1
 project=$(printf '%s\\n' "$listing" | awk '
/^((net vlan Common\\/qa_(client|server))|(net self Common\\/qa_(back|front))|(ltm node Common\\/qa_backend_[ab])|(ltm pool Common\\/qa_origin)|(ltm virtual Common\\/qa_vip)) \\{$/ {n++;skip=1}
skip {if(/^}$/)skip=0;next}
END{if(n!=8||skip)exit 1}
/^net fdb vlan Common\\/qa_(server|client) \\{ \\}$/ {fdb++;next}
/^net route-domain Common\\/0 \\{$/ {dom=1}
dom && /^        Common\\/qa_(server|client)$/ {d++;next}
/^net interface 1\\.[12] \\{$/ {port=1}
port && /^    media-active 10000T-FD$/ {m++;next}
/^}$/ {dom=0;port=0}
END{if(fdb!=2||d!=2||m!=2)exit 1}
${fixtureProof}
{print}' ) || return 1
 [[ $(printf '%s\\n' "$project"|digest) = "$original" ]] || return 1
 ${ntp||category||partition?'[[ "$original" = "$prior" ]] && [[ $(sha256sum /config/bigip.conf /config/bigip_base.conf|digest) = "$saved" ]]; return $?':''}
 # Compare with the previous image too. The schedule counter is never
 # reset on the device or ignored by the transaction guard.
 [[ $(printf '%s\\n' "$project" | awk '
 /^sys software update \\{$/{f=1}
 f && /^    errors 3$/{x++;sub(/3$/,"2")}
 /^}$/{f=0}
 {print}
 END{if(x!=1)exit 1}' | digest) = "$prior" ]] &&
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
export async function cleanupFixture(guest,client,confirm,grant,root){
 const ntp=grant.wizardFixture==='qa106-ntp-recovery';
 const category=grant.wizardFixture==='qa106-category-recovery';
 const partition=grant.wizardFixture==='qa106-partition-recovery';
 const script=cleanupProgram(grant.references[category||partition?1:0],grant.cleanup,ntp,category,partition);
 const prefix=root+'/trial-'+grant.cleanup.journal+(category||partition?'-qa106-linux2-':ntp?'-qa106-linux1-':'-qa106-docker1-');
 const phases=partition?['setup','plain-AAAAAAAAAAAAAAAA','traced-AAAAAAAAAAAAAAAA',
  'empty-0-deploy','empty-0-rollback','empty-1-deploy','empty-1-rollback','empty-2-deploy','failure-QA_UNCONFIRMED']:category?['setup','settings-0-deploy','settings-0-rollback','settings-1-deploy','settings-1-rollback','settings-2-deploy','failure-QA_UNCONFIRMED']:ntp?['setup','extended-0-deploy','extended-0-rollback','extended-1-deploy','extended-1-rollback','extended-2-deploy','failure-QA_UNCONFIRMED']:['setup','browser-0-deploy','failure-QA_UNCONFIRMED'];
 for(const [i,key] of phases.entries()){
  const stage=JSON.parse(protectedFile(prefix+'stage-'+(i+1)+'.json',2048));
  check(stage.value===key&&stage.at<grant.issued);
 }
 await confirm();
 console.error('Recovery phase journal');
 const child=openGuest(guest,script),closed=once(child,'close');
 const out=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 try{
  check((await out.next()).value?.startsWith('PTY '));
  check((await out.next()).value==='READY');
  await confirm();
  check(trialHttp(client)==='A'.repeat(16));
  await confirm();
  console.error('Recovery phase inverse validated');
  child.stdin.end('CLEANUP\n');
  check((await out.next()).value==='RESTORED'&&(await closed)[0]===0);
 }finally{child.stdin.end();const [code]=await closed;if(code)console.error('Recovery exit',code)}
 return {result:'OBSERVED',cleanup:true,status:'CLEANUP_ONLY',productionApproved:false};
}
