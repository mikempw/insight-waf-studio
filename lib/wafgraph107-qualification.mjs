// An exact, empty-system, two-stage example. The old service summaries,
// a pre-existing policy and fixture 44 cannot authorize this operation.
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from './live-verify.mjs';
import {nativePath} from './plan-runtime.mjs';
import {validatedProbe} from './validation-probe107.mjs';
import {waftReview,waftRow} from './waft107-qualification.mjs';
import {pairedWafGraph107,wafGraph107 as example,ve107Form} from '../public/ve-scope107.mjs';

const check=ok=>{if(!ok)throw Error('WAF_GRAPH_UNQUALIFIED')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const snap=s=>typeof s==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}$/.test(s);
const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const parent='asm policy /Common/qa_guard';
const command='studio-waf107-attachment';
const declaration=parent+' { active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8 }\n';
const create=waftRow.command,remove='delete '+parent;
const {service,undo}=example;
const deletes=undo.split('\n').slice(0,-1);
const proposal='df1874021cbb43e5a8f01b81f9a524ef06ba12c6a58c9f97ec0bed92a6737b21';
const inverse='e69a7c2014dfd9c76e8b57191ce070c9a385cf6410514ae8ba9a9b0ad0328de7';
const policy='9428286631d0d8df255bf28b8a2544a8287ddeefede8320dd9fe47c7661db33f';
const removal='2746f662a19d706d4ddaffe05e1b8c434e1251b31df896510413157710e10c49';
export const graphScope107='f71b6063a36853f8d291d7fe66365d4c805321da5e29799caa1a687514e6a6f3';
const revision='e5189c958f156a48334e297f621ffb728bfa0e9f';
const trialCode='5143c794368b41966f92934b1314eedfba4e27963fc55b6e161045787e802e15';
const pins=['bac3be504f4e8360cf9f3dd23bd98c35cb1b828b95b29f1975b840d55682d16e','8a241a7583c533218af626a66c4aab3f52c2446cc3a8e9e4c3d8f1e9f53bb422'];
export const graphRow=Object.freeze({module:'asm',task:'Policy attachment',object:'/Common/qa_service',
 kind:'ltm virtual',key:'ltm virtual /Common/qa_service',command,extension:true,create:true,family:'paired107',id:'wafgraph'});
const absent='STUDIO107 wafgraph asm,ltm ABSENT COMPLETE\n';
const retained=(root,identity)=>'STUDIO107 wafgraph asm,ltm ATTACHED '+root+' '+identity+' COMPLETE\n';
export function graphAnchor(raw){
 const match=typeof raw==='string'&&/^STUDIO107 wafgraph asm,ltm ATTACHED ([0-9a-f]{64}) ([0-9a-f]{64}) COMPLETE\n$/.exec(raw);
 check(match&&match[1]!==match[2]);
 return {graphParent:match[1],graphIdentity:match[2]};
}
export function graphState(rows,raw,held){
 check(arguments.length===3&&same(rows,[graphRow])&&typeof held==='boolean'&&(held?graphAnchor(raw):raw===absent));
 return true;
}
function exact(rows){
 check(same(rows,[graphRow])&&command===example.id&&command===example.change&&create===example.create&&
  hash(create)===policy&&hash(remove)===removal&&hash(service)===proposal&&hash(deletes.join('\n'))===inverse&&
  deletes.length===6&&undo===[...deletes,remove].join('\n')&&
  hash(declaration)==='00bb8c61a50011604299a3d3affe43244ab82af6f0ee0135b67772752986b1cf');
}
export function graphUndo(rows){
 exact(rows);
 return [...deletes,remove];
}
export function qualifiedGraph(rows,lines){
 check(arguments.length===2&&same(graphUndo(rows),lines)&&pairedWafGraph107===true&&
  ve107Form('asm','Policy attachment')===example&&same(example.rows,[{ve107:true,module:'asm',task:'Policy attachment',
   object:'/Common/qa_service',value:'/Common/qa_guard'}]));
 const grants=new Set();
 let last=0;
 for(const [i,pin] of pins.entries()){
  check(hex(pin));
  const slot=i+1,raw=read('../evidence/waf-107-projected-'+slot+'.json');
  check(pin===hash(raw));
  const record=JSON.parse(raw),{grant,started,guards,finished}=record;
  check(hex(grant)&&grant!==trialCode&&!grants.has(grant)&&Array.isArray(guards)&&guards.length===6);
  grants.add(grant);
  const times=[started,...guards,finished];
  check(started>last&&times.every((t,j)=>Number.isSafeInteger(t)&&(!j||t>times[j-1]))&&
   finished-guards.at(-1)>=3000&&finished-started<2700000);
  last=finished;
  check(same(record,{version:'1.07',source:revision,slot,grant,trial:trialCode,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result:{
    result:'OBSERVED',status:'RESTORED',scope:graphScope107,version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',
    fixedGraphRollbackVerified:true,selectedFieldsVerified:true,policy,proposal,inverse,remove:removal,
    enforcementModes:['transparent','transparent','transparent'],policyUnchanged:true,postStateInverses:['CLEAN','CLEAN'],
    reconciled:false,cleanup:true,disposableCopy:true,strictService:'REVIEW',offlineRollbackVerified:false,
    trafficVerified:false,productionApproved:false,deploymentEnabled:false}}));
 }
 return true;
}
export async function graphReview(rows,raw,snapshot){
 check(arguments.length===3&&snap(snapshot)&&graphState(rows,raw,false)&&qualifiedGraph(rows,graphUndo(rows)));
 await waftReview([waftRow],'STUDIO107 waft asm,ltm ABSENT COMPLETE\n',snapshot);
 const modeled=await replayGraphService();
 return {graphScope:graphScope107,undo,baseline:hash(raw),modeled,decision:'REVIEW',
  risks:[{code:'SEPARATE_INVERSE',reason:'The general offline model requires review for the existing ASM policy and LTM action. Only this fixed two-stage example has a separate graph and recovery check. Policy content and traffic behavior remain unverified.'}]};
}
// Offline comparison only. Return a baseline digest, never a grant.
export async function replayGraphService(){
 check(!arguments.length);
 exact([graphRow]);
 const base='sys global-settings { hostname lab.example.invalid }\n'+declaration;
 const target='17.5.1.6',rollback=deletes.join('\n');
 const input=JSON.stringify({operation:'verify',mode:'merge',base,change:service,rollback,strict:true,target});
 const ctx={atob,TextDecoder,TextEncoder,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(read('../public/offline-worker.js'),ctx);
 await ctx.onmessage({data:{mode:9,base,change:service,network:'',strict:true,target:target+'\n'+rollback}});
 const native=spawnSync(nativePath,['review','-'],{input,env:{},encoding:'utf8',windowsHide:true,timeout:15000});
 const tx=ctx.tx;
 // The generic strict verifier still requires review. Only this separate
 // graph rehearsal covers the exact six-object delta and supplied order.
 check(!native.error&&native.status===2&&same(tx,JSON.parse(native.stdout))&&tx.strict===true&&tx.status==='REVIEW'&&
  tx.change_report.decision==='BLOCK'&&tx.rollback_gate.verified===false&&tx.manual_rollback.matches_baseline===true&&
  tx.generated_rollback.status==='NOT_RUN'&&tx.manual_rollback.status==='REVIEW'&&same(tx.manual_rollback.residual_objects,[])&&
  same(tx.change_report.sha256,{baseline:hash(base),proposal,network:null,rollback:inverse})&&
  same(tx.findings.map(f=>f.code),['LTM_POLICY_SCOPE','STRICT_COVERAGE','ROLLBACK_REQUIRED'])&&
  same(tx.coverage.gaps.map(g=>[g.source,g.object,g.codes]),[
   ['baseline',parent,['PARTIAL_MODEL']],['candidate','ltm policy /Common/qa_enforce',['LTM_POLICY_SCOPE']]])&&
  same(tx.manual_rollback.steps.map(s=>[s.action+' '+s.object,s.status]),deletes.map(cmd=>[cmd,'STAGED'])));
 // Bind a dependency-aware inverse independent of the generic model.
 const dependencies=[[],[parent],[],[],[2,3],[0,1,4]];
 const objects=service.trimEnd().split('\n').map(line=>line.slice(0,line.indexOf(' { ')));
 check(objects.length===6&&new Set(objects).size===6);
 const present=new Set(objects.keys());
 for(const line of deletes){
  const i=objects.indexOf(line.slice(7));
  check(present.delete(i)&&[...present].every(k=>!dependencies[k].includes(i)));
 }
 check(present.size===0);
 return hash(base);
}
function exporter(){
 let text=read('waft107-export.sh');
 check(hash(text)==='241778aaae383bd940ad139bb6c3db2fe175b5a21aa61a8a5731697ab8ce48e4');
 for(const [src,dst] of [
  ['import json','import hashlib\nimport json'],
  ['    return 0\n\ntry:',"    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()\n\ntry:"],
  ['    if status:', '    if type(status) is int:'],
  ["    print('CHECKED')","    print('CHECKED ' + status)"],
  ['[[ "$marker" = CHECKED ]] || exit 43;;','[[ "$marker" =~ ^CHECKED\\ ([a-f0-9]{64})$ ]] || exit 43; echo "${BASH_REMATCH[1]}";;']
 ]){
  check(text.split(src).length===2);
  text=text.replace(src,()=>dst);
 }
 return text;
}
export function graphProgram(action,plan,rows){
 exact(rows);
 check(arguments.length===3&&plan?.change===command&&['inspect','review','deploy','rollback'].includes(action));
 if(action!=='rollback')qualifiedGraph(rows,graphUndo(rows));
 const args=['action='+action,"create='"+create+"'","remove='"+remove+"'",
  'declaration='+hash(declaration),'payload='+Buffer.from(declaration).toString('base64'),
  'service_hash='+proposal,'service_payload='+Buffer.from(service).toString('base64'),
  'remove_service=('+deletes.map(s=>"'"+s+"'").join(' ')+')'];
 if(action!=='inspect'){
  check(plan.format===2&&plan.graphScope===graphScope107&&plan.undo===undo&&snap(plan.original)&&hex(plan.untouched)&&
   hex(plan.boot)&&plan.baseline===hash(absent));
  args.push("original='"+plan.original+"'",'saved='+plan.untouched,'approved_boot='+plan.boot);
  if(action==='rollback'){
   const {changed,graphParent,graphIdentity}=plan;
   check(snap(changed)&&changed!==plan.original&&hex(graphParent)&&hex(graphIdentity)&&graphParent!==graphIdentity&&
    plan.after===hash(retained(graphParent,graphIdentity)));
   args.push("changed='"+changed+"'",'parent_root='+graphParent,'identity='+graphIdentity);
  }
 }
 const projection=read('wafgraph107-projection.sh');
 check(hash(projection)==='3c766383f9a9f667dbda449171015c83b3f2ef0d1e7fb5f1f4efa5f9e2d417aa');
 const guard=read('live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");
 const probe=validatedProbe().replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const script=['set -o pipefail','boot=$(sha256sum /proc/sys/kernel/random/boot_id|cut -c1-64) || exit 70',
  guard,probe,'(',...args,exporter(),projection,read('wafgraph107-guest.sh'),')'].join('\n');
 check(Buffer.byteLength(script)<110000&&!script.includes('commit_priority')&&!script.includes('submit cli transaction\n'));
 return script;
}
