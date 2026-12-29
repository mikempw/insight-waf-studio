// Read-only side channel for an already isolated bot exercise. The regular
// guest program and its recovery decisions must remain independent.
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('bot107-diagnostic.py',import.meta.url),'utf8').replaceAll('\r\n','\n');
const command='create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled';
const inverse='delete security bot-defense profile /Common/qa_bot';
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const check=ok=>{if(!ok)throw Error('BOT_DIAGNOSTIC_UNCONFIRMED')};

// After the deploy guest reports READY, launch this with openGuest on the
// same reserved channel. Wait for READY, then send COMPARE once the existing
// APPLY frame returns or fails, before the outer HTTP fixture is closed.
export function botDiagnosticProgram(ref,plan){
 check(arguments.length===2&&ref?.disposableCopy===true&&ref.modules==='apm,asm,ltm'&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&[ref.boot,ref.running,ref.saved,ref.point,ref.config,ref.target].every(hex)&&
  plan?.format===2&&plan.change===command&&plan.undo===inverse&&plan.boot===ref.boot&&!plan.changed&&
  typeof plan.original==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(plan.original));
 const baseline=plan.original.split(' ')[4];
 check(baseline===plan.untouched&&baseline!==ref.running);
 return 'set +x\nulimit -c 0 || exit 1\nexec timeout -k 1 145 python3 -I -B -S -c '+
  quote(source)+' '+ref.boot+' '+baseline+' 2>/dev/null';
}

const entry=/^(APM|ASM|AUTH|BOT|CM|FILTER|LOG|LTM|NET|NODE|OTHER|POOL|SECURITY|SYS|VADDR|VIRTUAL)_(EDIT|MORE|LESS)$/;
export function parseBotDiagnostic(line){
 check(arguments.length===1&&typeof line==='string'&&line.length<=320&&/^[A-Z0-9_ ]+$/.test(line));
 const [marker,profile,raw,peers,...changes]=line.split(' ');
 check(marker==='BOT107'&&['ABSENT','PINNED','VARIANT'].includes(profile)&&
  ['RAW_SAME','RAW_DIFF'].includes(raw)&&['PEERS_SAME','PEERS_DIFF'].includes(peers));
 const different=peers==='PEERS_DIFF';
 check(different===(changes.length>0)&&(!different||raw==='RAW_DIFF')&&
  (profile!=='VARIANT'||different));
 if(changes.length!==1||changes[0]!=='ORDER'){
  let previous='';
  for(const token of changes){
   const match=entry.exec(token);
   check(match&&match[1]>previous);
   previous=match[1];
  }
 }
 return {profile,rawChanged:raw==='RAW_DIFF',normalizedChanged:different,changes,
  diagnosticOnly:true,productionApproved:false,deploymentEnabled:false};
}
