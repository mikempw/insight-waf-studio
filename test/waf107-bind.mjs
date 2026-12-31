// Test-only workflow94 operation. No user-provided declarations, provisioning,
// traffic tests or writes to an original disk. The controller verifies the
// enrolled pair, current grant and isolated copy on every confirmation.
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {runInNewContext} from 'node:vm';
import {nativePath,openGuest} from '../lib/plan-runtime.mjs';
import {splitWaf107} from './waf107-split.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=ok=>{if(!ok)throw Error('WAF_BIND_UNCONFIRMED')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const spec=splitWaf107();
const {version,build,modules,detached,service}=spec;
const inverse=service.rollback.split('\n');
const keys=inverse.map(x=>x.slice(7));
const quote=s=>{check(!/['\r\n\0]/.test(s));return "'"+s+"'"};
const array=xs=>'('+xs.map(quote).join(' ')+')';
function section(name,from,to){
 const source=read(name);
 const i=source.indexOf(from),j=source.indexOf(to,i);
 check(i>=0&&j>i&&source.lastIndexOf(from)===i);
 return source.slice(i,j);
}
const interactive=read('../offline/src/interactive.sh')
 .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
 .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
const preamble=section('attended-waf.sh','unset LC_ALL','\nrestore(){');
const recover=section('rc46-lab.sh','reconcile_asm(){','\nfinish(){');
const detachedUndo=section('waf107-merge.sh','nominal(){','\nfinish(){');
// Extend the bound on-guest export check. Keep all strict identity, mode,
// JSON parsing, file ownership and cleanup checks. Emit only a digest into
// a shell variable, never a policy or a digest on the controller channel.
function exportCheck(){
 let text=read('attended-waf-export.sh');
 for(const [from,to] of [
  ['import json','import hashlib\nimport json'],
  ['    return 0\n\ntry:',"    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()\n\ntry:"],
  ['    if status:', '    if type(status) is int:'],
  ["    print('CHECKED')","    print('CHECKED ' + status)"],
  ['[[ "$marker" = CHECKED ]] || exit 43;;','[[ "$marker" =~ ^CHECKED\\ ([a-f0-9]{64})$ ]] || exit 43; echo "${BASH_REMATCH[1]}";;']
 ]){
  check(text.split(from).length===2);
  text=text.replace(from,()=>to);
 }
 return text;
}
const guestBody=[read('../lib/live-guard.sh'),'(',
 'objects='+array(['asm policy /Common/qa_guard',...keys]),'services='+array(keys),'remove_service='+array(inverse),
 'detached=yes','declaration='+hash(detached.declaration),'create='+quote(detached.change),
 'payload='+Buffer.from(detached.declaration).toString('base64'),
 'service_hash='+hash(service.change),'service_payload='+Buffer.from(service.change).toString('base64'),
 recover,exportCheck(),preamble,detachedUndo,read('waf107-bind.sh'),')'].join('\n');
const probe=read('../offline/src/probe.sh')+'\n'+interactive+'\nexec 3<&0 </dev/null';
export function wafBindFixture(){
 check(!arguments.length&&interactive.includes('timeout -k 2 35')&&interactive.includes('timeout --foreground')&&
  preamble.includes('owned(){')&&preamble.includes('readback(){')&&recover.includes('publish asm policy')&&
  inverse.length===6&&inverse.every(x=>x.startsWith('delete ltm '))&&!/^asm policy /m.test(service.change)&&
  detached.rollback==='delete asm policy /Common/qa_guard'&&detached.change.includes('blocking-mode disabled'));
 return hash(JSON.stringify(['107/isolated-asm-bind',spec,hash(probe),hash(guestBody),hash(read('../public/offline-worker.js'))]));
}
function reference(ref,slot,copy){
 check(ref&&Object.getPrototypeOf(ref)===Object.prototype);
 const {target,boot,config,point,running,saved}=ref;
 check([target,boot,config,point,running,saved].every(hex)&&same(ref,{
  name:'F5BIGIP'+slot,modules:copy||slot===1?modules:'apm,ltm',target,boot,config,point,running,saved,
  ...copy&&{disposableCopy:true}
 }));
}
export function wafBindScope(side,step,ref){
 check(arguments.length===3&&['1','2'].includes(side)&&step==='waf-split');
 reference(ref,+side,true);
 return hash(JSON.stringify(['107/asm-bind-copy',side,step,ref,wafBindFixture()]));
}
export function wafBindTarget(grant,side,step){
 check(arguments.length===3);
 return bindingTarget(grant,side,step,wafBindScope);
}
function bindingTarget(grant,side,step,scope){
 check(grant?.scope==='workflow94'&&grant.deploymentEnabled===false&&
  grant.disposableCopies===false&&!['moduleWorker','platformTrial','cleanup'].some(k=>Object.hasOwn(grant,k)));
 const {references,moduleTrial:ref}=grant;
 check(grant.wizardFixture===scope(side,step,ref)&&Array.isArray(references)&&references.length===2);
 reference(references[0],1,false);
 reference(references[1],2,false);
 for(const key of ['target','boot','config','point'])check(references[0][key]!==references[1][key]);
 for(const key of ['boot','config','point'])check(references.every(r=>r[key]!==ref[key]));
 const original=references[+side-1];
 // As for waf-policy, slot 2 has a separately provisioned ASM/LTM
 // copy. Preserve the original slot 1 scope and saved-file check.
 check(ref.target===original.target&&(side==='1'?ref.saved===original.saved:ref.running!==original.running));
 return ref;
}
export function wafBindProgram(ref){
 check(arguments.length===1);
 wafBindScope(ref.name.slice(-1),'waf-split',ref);
 return [probe,'boot='+ref.boot,'running='+ref.running,'saved='+ref.saved,guestBody].join('\n');
}
// The old fixture remains byte-for-byte reproducible to audit the archived
// summary. New runs require a new grant and also inspect applied LTM fields.
const marker='stable_post && effective && service_inverse || exit 89';
const projection=read('waf107-projection.sh');
const projectedBody=guestBody.replace(marker,()=>[
 marker,projection,'retained && service_projection && retained || exit 95',
 "echo 'VERIFIED SERVICE GRAPH'"
].join('\n'));
export function wafGraphFixture(){
 check(!arguments.length&&guestBody.split(marker).length===2&&projection.startsWith('# Positive readback'));
 return hash(JSON.stringify(['107/isolated-asm-projection',wafBindFixture(),hash(projectedBody),hash(read('waf107-graph.mjs'))]));
}
export function wafGraphScope(side,step,ref){
 check(arguments.length===3);
 return hash(JSON.stringify(['107/asm-projection-copy',wafBindScope(side,step,ref),wafGraphFixture()]));
}
export function wafGraphTarget(grant,side,step){
 check(arguments.length===3);
 return bindingTarget(grant,side,step,wafGraphScope);
}
export function wafGraphProgram(ref){
 check(arguments.length===1);
 wafGraphScope(ref.name.slice(-1),'waf-split',ref);
 return [probe,'boot='+ref.boot,'running='+ref.running,'saved='+ref.saved,projectedBody].join('\n');
}
export async function wafBindPreflight(){
 check(!arguments.length);
 const ctx={TextDecoder,TextEncoder,atob,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(read('../public/offline-worker.js'),ctx);
 for(const row of [detached,service]){
  const {base,change,rollback,mode}=row;
  const input=JSON.stringify({operation:'verify',mode,base,change,rollback,target:version,strict:true});
  const result=spawnSync(nativePath,['review','-'],{input,env:{},encoding:'utf8',windowsHide:true,timeout:15000});
  check(!result.error&&result.status===(row===detached?0:2));
  ctx.tx=null;
  await ctx.onmessage({data:{mode:row===detached?8:9,base,change,target:version+'\n'+rollback,strict:true,network:''}});
  const tx=ctx.tx;
  check(same(tx,JSON.parse(result.stdout))&&tx.strict===true&&
   same(tx.change_report.sha256,{baseline:hash(base),proposal:hash(change),network:null,rollback:hash(rollback)})&&
   tx.manual_rollback.matches_baseline===true&&same(tx.manual_rollback.residual_objects,[]));
  if(row===detached){
   check(tx.status==='PASS'&&tx.generated_rollback.script===rollback+'\n'&&tx.rollback_gate.verified===true&&
    tx.generated_rollback.matches_baseline===true&&tx.change_report.coverage_gaps===0&&tx.findings.length===0);
  }else{
   // This isolated negative control tests the two existing coverage gaps.
   // It must not convert a strict review into a deployable proposal.
   check(tx.status==='REVIEW'&&tx.change_report.decision==='BLOCK'&&tx.rollback_gate.verified===false&&
    tx.generated_rollback.status==='NOT_RUN'&&tx.manual_rollback.status==='REVIEW'&&
    same(tx.findings.map(f=>f.code),['LTM_POLICY_SCOPE','STRICT_COVERAGE','ROLLBACK_REQUIRED'])&&
    same(tx.coverage.gaps.map(g=>[g.source,g.object,g.codes]),[
     ['baseline','asm policy /Common/qa_guard',['PARTIAL_MODEL']],
     ['candidate','ltm policy /Common/qa_enforce',['LTM_POLICY_SCOPE']]])&&
    same(tx.manual_rollback.steps.map(s=>[s.action+' '+s.object,s.status]),inverse.map(cmd=>[cmd,'STAGED'])));
  }
 }
}
function transport(args,target){
 check(Array.isArray(args)&&typeof args[8]==='string'&&typeof args[4]==='string');
 const address=args[8].slice(5),socket=args[4];
 check(isIPv4(address)&&hash(address)===target&&
  same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+address]));
 const s=lstatSync(socket);
 check(realpathSync(socket)===socket&&s.isSocket()&&s.uid===process.getuid()&&(s.mode&0o077)===0);
 return [s.dev,s.ino];
}
const used=new Set();
export async function wafBindTrial(guest,confirm,reference){
 check(arguments.length===3&&process.platform==='linux'&&typeof confirm==='function');
 const [args,ref]=structuredClone([guest,reference]),program=wafGraphProgram(ref);
 const identity=transport(args,ref.target),key=hash(JSON.stringify([ref.target,ref.boot,ref.point]));
 check(!used.has(key));used.add(key);
 const permit=async action=>{
  check(await confirm(action)===true&&same([args,ref],[guest,reference])&&same(identity,transport(args,ref.target)));
 };
 await wafBindPreflight();
 const {archivedWafGraph107}=await import('./waf107-graph.mjs');
 check(archivedWafGraph107().fixedGraphRollbackVerified===true);
 await permit('BEGIN');
 const child=openGuest(args,program),closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 try{
  for(const [action,events] of [
   ['CREATE',['VERIFIED POLICY']],
   ['ATTACH',['TRANSPARENT DETACHED','VERIFIED SERVICE']],
   ['DETACH',['VERIFIED SERVICE GRAPH','TRANSPARENT ATTACHED','SERVICE INVERSE CLEAN']],
   ['REMOVE',['TRANSPARENT DETACHED','POLICY INVERSE CLEAN']]
  ]){
   for(const message of events){
    const observed=await next();
    if(typeof observed==='string'&&/^GRAPH_CHECK [0-9]{1,3} [0-9]{1,3} [A-Za-z0-9._:/{} -]{0,4096}$/.test(observed))console.error(observed);
    check(observed===message);
   }
   await permit(action);
   child.stdin.write(action+'\n');
  }
  child.stdin.end();
  const restored=await next();
  check(restored==='RESTORED no'&&(await lines.next()).done&&(await closed)[0]===0);
  await permit(restored);
  return {result:'OBSERVED',status:'RESTORED',scope:wafGraphFixture(),version,build,modules,
   fixedGraphRollbackVerified:true,selectedFieldsVerified:true,
   policy:hash(detached.change),proposal:hash(service.change),inverse:hash(service.rollback),remove:hash(detached.rollback),
   enforcementModes:['transparent','transparent','transparent'],policyUnchanged:true,postStateInverses:['CLEAN','CLEAN'],
   reconciled:restored==='RESTORED yes',cleanup:true,disposableCopy:true,
   strictService:'REVIEW',offlineRollbackVerified:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 }finally{
  child.stdin.end();
  const [code]=await closed;
  if(code!==0)console.error('WAF split trial unconfirmed',Number.isInteger(code)?code:'transport');
 }
}
