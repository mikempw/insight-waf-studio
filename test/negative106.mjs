// Fixed, validate-only stage 3 control. No candidate text or verb from
// the offline worker is ever interpolated in a guest program.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {readFileSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {createInterface} from 'node:readline';
import {openGuest} from '../lib/plan-runtime.mjs';
import {hash,decodeInventory} from '../lib/live-verify.mjs';
import {compileProposal} from '../lib/verified-plan.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';
import {dependencyCases,tagCase} from './qa106-fixtures.mjs';

const check=ok=>{if(!ok)throw Error('NEGATIVE_UNCONFIRMED')};
const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const platforms=['win32','linux','docker'];
const cases=[
 ...dependencyCases.flatMap(({id,change,remedy})=>[[id,change,'dependency'],[id+'-corrected',remedy,'ready']]),
 ['fixed-tag',tagCase.change,'blocked'],['fixed-tag-combined',tagCase.combined,'rejected'],
 ['automatic-tag',tagCase.remedy,'ready'],['automatic-tag-combined',tagCase.remedyCombined,'pair']
];

export function negativeScope(platform){
 return platforms.includes(platform)?hash(JSON.stringify(['validate-only',platform,cases])):null;
}

export function negativeProgram(ref){
 check([ref.boot,ref.saved].every(v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v)));
 check(['asm,ltm','apm,ltm'].includes(ref.modules));
 // Include remedy keys so the scoped inventory proves that the optional
 // profile is absent. Inspecting a missing reference alone would stop early.
 const rows=compileProposal([...dependencyCases.map(r=>r.remedy),tagCase.remedy].join('\n'));
 const keys=rows.map(r=>r.key).join('|');
 const profiles=rows.filter(r=>r.profile).map(r=>r.profile).join('|');
 check(/^[a-zA-Z0-9_ /|-]+$/.test(keys)&&profiles==='/Common/studio_trial_client');
 const projection=read('../lib/plan-guest.sh').split('# Bind all other objects')[0];
 check(projection.includes('inventory(){')&&!projection.includes('commit'));
 const lock=read('../lib/live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'');
 check(lock.includes('guard_submission(){')&&!lock.includes('commit_priority'));
 const script=[
  'set -o pipefail','boot='+ref.boot,lock,validatedProbe(),
  read('../lib/plan-defaults.sh'),read('../lib/plan-profiles.sh'),
  "keys='"+keys+"'","profile_refs='"+profiles+"'",
  'action=inspect format=2 profiles=yes network_plan=yes interface_refs=',
  projection,`
expected=$first
unchanged(){
 guard_submission &&
 [[ "$(sha256sum /config/bigip.conf /config/bigip_base.conf|digest)" = ${ref.saved} ]] &&
 [[ "$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' |sort|paste -sd,)" = '${ref.modules}' ]]
}
unchanged || exit 80
before=$(inventory | base64 -w0) || exit 81
[[ -n "$before" ]] || exit 82
echo "$before"
trial(){
 local number="$1" permit result
 shift
 IFS= read -r -t 120 -u 3 permit && [[ "$permit" = "CHECK $number" ]] || exit 83
 unchanged || exit 84
 result=$(interactive_check "$@") || exit 85
 unchanged || exit 86
 [[ "$result" = CLEAN || "$result" =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] || exit 87
 echo "$number $result"
}
`,
 ...cases.map(([,change],i)=>{
  const lines=change.split('\n');
  check(lines.every(line=>/^create (ltm|net) [a-zA-Z0-9_./:{} -]{1,1024}$/.test(line)||line===tagCase.undo));
  return 'trial '+i+' '+lines.map(line=>"'"+line+"'").join(' ');
 }),
 `after=$(inventory | base64 -w0) || exit 88
[[ "$before" = "$after" ]] && unchanged || exit 89
echo UNCHANGED`
 ].join('\n');
 check(Buffer.byteLength(script)<110000&&!/submit cli transaction(?! validate-only)/.test(script));
 return script;
}

async function offline(spec,snapshot,inventory){
 const {platform,node,folder,child,storage}=spec;
 const opts={stdio:['pipe','pipe','pipe'],windowsHide:true,timeout:90000};
 let app;
 if(platform==='docker'){
  app=spawn(process.execPath,['test/temporal-pipe.mjs',storage,'recover'],opts);
 }else{
  const win=platform==='win32';
  check([node,child,folder].every(p=>isAbsolute(p))&&node.endsWith(win?'/node.exe':'/node')&&
   child.endsWith('/negative106-child.mjs')&&(!win||(node===join(folder,'node.exe')&&child===join(folder,'../negative106-child.mjs'))));
  check(hash(readFileSync(child,'utf8').replaceAll('\r\n','\n'))===hash(read('./negative106-child.mjs')));
  app=spawn(node,[win?'../negative106-child.mjs':child],{...opts,cwd:folder});
 }
 const closed=once(app,'close');
 app.stdin.on('error',()=>{});
 app.stderr.on('data',b=>{
  const hint=b.toString().match(/NEGATIVE_OFFLINE (input|package|row-\d+)/);
  if(hint)console.error('Qualification step',hint[0]);
 });
 app.stdin.end(JSON.stringify({platform,snapshot,inventory,changes:cases.map(([,change])=>change)})+'\n');
 let output='';
 try{
  for await(const chunk of app.stdout){output+=chunk;check(output.length<16384)}
  check((await closed)[0]===0);
  const result=JSON.parse(output);
  check(result.platform===platform&&result.inventory===hash(decodeInventory(inventory))&&
   Array.isArray(result.rows)&&result.rows.length===cases.length);
  return result.rows;
 }finally{
  if(app.exitCode===null&&app.signalCode===null)app.kill();
  await closed;
 }
}

export function compareNegative(index,row,line){
 const [id,change,kind]=cases[index];
 const {digest,rust,wasm,findings,constraint,guard}=row;
 check(digest===hash(change)&&rust===wasm&&Array.isArray(findings)&&findings.length<=24&&
  findings.every(c=>typeof c==='string'&&/^[A-Z][A-Z0-9_]{1,63}$/.test(c)));
 const match=/^(\d+) REJECTED (01[0-9a-fA-F]{6}:3)$/.exec(line);
 const code=match?.[2].toLowerCase()??null;
 if(kind==='dependency'||kind==='rejected'){
  check(match&&match[1]===String(index)&&['FAIL','REVIEW'].includes(rust));
  if(kind==='dependency')check(findings.includes('UNRESOLVED')&&constraint===null&&
   /^(?:RUST_[A-Z_]+|RISK_BLOCK)$/.test(guard));
  else check(code===tagCase.code+':3'&&guard==='PAIR'&&findings.includes('VLAN_BATCH_RECOVERY'));
 }else{
  check(line===index+' CLEAN'&&rust==='PASS'&&findings.length===0);
  if(kind==='blocked')check(constraint==='VLAN_BATCH_RECOVERY'&&guard==='ROLLBACK_BLOCK');
  else check(constraint===null&&guard===(kind==='ready'?'READY':'PAIR'));
 }
 return {id,digest,rust,wasm,findings,constraint,guard,mcpd:code?'MCPD_REJECTED':'ACCEPTED',code};
}

// Called only within the authenticated isolated service fixture. The caller
// is responsible for fixture rollback and the final original-host checks.
export async function negativeTrial(spec,guest,client,confirm,ref,stage){
 const {platform}=spec;
 check(negativeScope(platform));
 await confirm();
 stage('negative-inspect');
 const app=openGuest(guest,negativeProgram(ref));
 const closed=once(app,'close');
 const lines=createInterface({input:app.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>{
  const {done,value}=await lines.next();
  check(!done&&value.length<=44000000);
  return value;
 };
 try{
  const first=await next();
  check(/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first));
  const inventory=await next();
  const raw=decodeInventory(inventory);
  check(/^ltm pool \/?Common\/qa_origin \{/m.test(raw)&&/^ltm node \/?Common\/qa_backend_a \{/m.test(raw)&&
   !/studio_trial_|qa_isolated|^\s+tag 3290\s*$/m.test(raw));
  await confirm();
  stage('negative-offline');
  const rows=await offline(spec,first.slice(4),inventory);
  const negative=[];
  for(const [i,[id]] of cases.entries()){
   await confirm();
   stage('validate-'+id);
   app.stdin.write('CHECK '+i+'\n');
   const line=await next();
   try{negative.push(compareNegative(i,rows[i],line))}
   catch(error){
    if(/^[0-9] (?:CLEAN|REJECTED 01[0-9a-fA-F]{6}:3)$/.test(line))
     console.error('Qualification step',id,line);
    throw error;
   }
  }
  app.stdin.end();
  check(await next()==='UNCHANGED'&&(await lines.next()).done&&(await closed)[0]===0);
  await confirm();
  return {platform,validationOnly:true,unchanged:true,negative};
 }finally{app.stdin.end();await closed}
}
