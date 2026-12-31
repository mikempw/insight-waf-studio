// Detached synthetic test server. Never accept directory credentials or
// request a login. Rollback of a retained, anchored journal remains available
// after a wizard option is withdrawn.
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from './live-verify.mjs';
import {validatedProbe} from './validation-probe107.mjs';
import {pairedLdap107,ldap107 as fixed,ve107Form} from '../public/ve-scope107.mjs';

const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=ok=>{if(!ok)throw Error('LDAP_UNQUALIFIED')};
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const snap=v=>typeof v==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}$/.test(v);
const key='apm aaa ldap /Common/qa_ldap';
const command='studio-apm107-ldap',undo='delete '+key;
export const ldapRow=Object.freeze({module:'apm',task:'AAA server',object:'/Common/qa_ldap',
 kind:'apm aaa ldap',key,command,extension:true,create:true,family:'paired107',id:'ldap'});
const source='a2bd867d359967b317cff501d85378e55969c220';
const trial='7310760ff8f427d13d6d020b7ce429a37cf4de6c2d41ce1ca26dd5809afe84b9';
export const ldapTrialScope='b941180b897ad981f1ef8ecc3121f06bd10215c6273e8fe490e5fe2ed44f1004';
const pins=['8eb5f9f6495ed5654b53112ad2877083ea80ce14cada70b0e20b6c4b1ed7bfce','8877972d4944caba09e9f95b2ba44db009342f115a5e14428758efad87e9a7bc'];
const marker=id=>'STUDIO107 ldap apm,ltm '+(id?'PRESENT '+id:'ABSENT')+' COMPLETE\n';
function exact(rows){
 check(same(rows,[ldapRow])&&fixed.id===command&&fixed.change===command&&fixed.undo===undo&&
  fixed.family==='ldap'&&fixed.separate===true&&same(fixed.commands,[])&&
  hash(fixed.preview)==='d50764017784f09c106adb5a8fec63c99fb3f4712f266e7bae5cd3e516cfa89d'&&
  same(fixed.rows,[{ve107:true,module:'apm',task:'AAA server',object:'/Common/qa_ldap',value:'192.0.2.22'}]));
}
export function ldapAnchor(raw){
 const match=typeof raw==='string'&&/^STUDIO107 ldap apm,ltm PRESENT ([a-f0-9]{64}) COMPLETE\n$/.exec(raw);
 check(arguments.length===1&&match&&raw===marker(match[1]));
 return {ldapIdentity:match[1]};
}
export function ldapState(rows,raw,held){
 exact(rows);
 check(arguments.length===3&&typeof held==='boolean'&&(held?ldapAnchor(raw):raw===marker()));
 return true;
}
function admitted(){
 check(pairedLdap107===true&&ve107Form('apm','AAA server')===fixed&&pins.length===2);
 const grants=new Set(),periods=[];
 for(const [i,pin] of pins.entries()){
  const slot=i+1;
  check(hex(pin));
  const raw=read('../evidence/ldap-107-'+slot+'.json');
  check(hash(raw)===pin);
  const record=JSON.parse(raw),{grant,started,guards,finished}=record;
  check(hex(grant)&&grant!==trial&&!grants.has(grant)&&Array.isArray(guards)&&guards.length===4);
  grants.add(grant);
  const times=[started,...guards,finished];
  check(started>0&&times.every((t,j)=>Number.isSafeInteger(t)&&(!j||t>times[j-1]))&&
   guards[2]-guards[1]>=2000&&guards[3]-guards[2]>=15000&&finished-guards[3]>=3000&&finished-started<2700000);
  periods.push({started,finished});
  const result={result:'OBSERVED',status:'RESTORED',scope:ldapTrialScope,version:'17.5.1.6',build:'0.0.25',modules:'apm,ltm',
   family:'ldap-copy',method:'tmsh-merge',template:'b35e398a099b1ddb3bc44e65ccd6a9cbfb82a55bdec3326e238125e0e9307a90',
   inverse:'634e4aa3d927a9c14a54db5de7266aa47c972219e80d9c5f44f15ae4a3605071',postStateInverse:'CLEAN',
   missingBind:'REJECTED 01071176:3',encryptedMarkerObserved:true,cleanup:true,disposableCopy:true,
   applianceLoggingVerified:false,authenticationVerified:false,offlineRollbackVerified:false,
   serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
  check(hash(undo)===result.inverse&&same(record,{version:'1.07',source,slot,grant,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result}));
 }
 // The VEs may be qualified in either order. Never pool overlapping trials.
 periods.sort((a,b)=>a.started-b.started);
 return periods[0].finished<periods[1].started;
}
export function qualifiedLdap(rows,inverse){
 exact(rows);
 check(arguments.length===2&&same(inverse,[undo])&&admitted());
 return true;
}
export function ldapReview(rows,raw,snapshot){
 check(arguments.length===3&&snap(snapshot)&&ldapState(rows,raw,false)&&qualifiedLdap(rows,[undo]));
 return {ldapScope:ldapTrialScope,undo,baseline:hash(raw),modeled:hash(raw),decision:'REVIEW',
  risks:[{code:'SEPARATE_INVERSE',reason:'A private temporary file on this isolated appliance holds a generated test value. Studio checks deletion against the new server before retention. Offline rollback, appliance audit content and authentication remain unverified.'}]};
}
const quote=text=>"'"+text.replaceAll("'","'\\''")+"'";
function guestHelper(review){
 let helper=read('ldap107-private.py');
 check(hash(helper)==='b66810e4ad0426aa0b37f718dc06a35eccb3b5e8eb0123b62ef1c940a8a5020c');
 if(review){
  // A separate no-commit variant runs both controls, scrubs and unlinks
  // before reporting successful validation. No commit verb exists here.
  const begin=helper.indexOf('    print("VALIDATED",flush=True)');
  const end=helper.indexOf('   finally:',begin);
  check(begin>0&&end>begin);
  helper=(helper.slice(0,begin)+helper.slice(end)).replace('print("COMMITTED",','print("VALIDATED",');
  check(!helper.includes('invoke(False)')&&!helper.includes('CREATE'));
 }
 return helper;
}
export function ldapProgram(action,plan,rows){
 exact(rows);
 check(arguments.length===3&&plan?.change===command&&['inspect','review','deploy','rollback'].includes(action));
 if(action!=='rollback')check(admitted());
 const args=['action='+action,"remove='"+undo+"'"];
 if(action!=='inspect'){
  check(plan.format===2&&plan.ldapScope===ldapTrialScope&&plan.undo===undo&&snap(plan.original)&&
   hex(plan.untouched)&&hex(plan.boot)&&plan.baseline===hash(marker()));
  args.push("original='"+plan.original+"'",'saved='+plan.untouched,'approved_boot='+plan.boot);
  if(action==='rollback'){
   check(snap(plan.changed)&&plan.changed!==plan.original&&plan.original.slice(-130)===plan.changed.slice(-130)&&
    hex(plan.ldapIdentity)&&plan.after===hash(marker(plan.ldapIdentity)));
   args.push("changed='"+plan.changed+"'",'identity='+plan.ldapIdentity);
  }
 }
 const guard=read('live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null")
  .replace('guard_submission(){','guard_snapshot(){');
 const probe=validatedProbe().replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const commit=['rollback','deploy'].includes(action)?submitProgram().replace('commit_priority() (','commit_ldap() (')
  .replace('guard_submission && send_line','guard_submission "$@" && send_line'):'';
 const projection=read('ldap107-read.py');
 check(hash(projection)==='1e8271cfb043e753559e7ff03e7e6d9e0eeb4adf115dfe23330996a8e7e61199'&&
  guard.includes('guard_snapshot(){')&&(!commit||commit.includes('guard_submission "$@" && send_line')));
 const privateCode=['review','deploy'].includes(action)?quote(guestHelper(action==='review')):"''";
 const body=read('ldap107-guest.sh').replace('@PROJECT@',()=>quote(projection)).replace('@HELPER@',()=>action==='deploy'?privateCode:"''")
  .replace('@REVIEW@',()=>action==='review'?privateCode:"''");
 const script=['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  guard,probe,commit,'(',...args,body,')'].join('\n');
 check(Buffer.byteLength(script)<110000&&!/save sys config|modify sys provision|@HELPER@|@REVIEW@|@PROJECT@/.test(script));
 return script;
}
