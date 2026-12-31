// Synthetic references, no transport. The shell tests run the guarded guest
// tail in a sandbox with fixed fake TMSH and only a local temporary file.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {registerHooks} from 'node:module';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {nativePath} from '../lib/plan-runtime.mjs';
import {splitWaf107} from './waf107-split.mjs';
import {wafGraphFixture,wafGraphScope,wafGraphTarget,wafGraphProgram,wafBindFixture,wafBindScope,wafBindTarget,wafBindProgram,wafBindPreflight} from './waf107-bind.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
 name:'F5BIGIP'+(i+1),modules,target:digest('target'+i),boot:digest('boot'+i),point:digest('point'+i),
 config:digest('config'+i),running:digest('running'+i),saved:digest('saved'+i)
}));
const ref={...references[0],disposableCopy:true,boot:digest('copy-boot'),point:digest('copy-point'),config:digest('copy-config')};
const step='waf-split',scope=ref=>wafBindScope('1',step,ref);
const grant={references,scope:'workflow94',moduleTrial:ref,wizardFixture:scope(ref),deploymentEnabled:false,disposableCopies:false};
const bash=process.platform==='win32'?join(process.env.ProgramFiles,'Git/bin/bash.exe'):'/bin/bash';
const options={skip:!existsSync(bash)&&'Requires bash'};
const {detached,service}=splitWaf107();
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');

test('fresh field projection is copy-scoped and refuses an archived grant',options,()=>{
 const script=wafGraphProgram(ref);
 const checked=spawnSync(bash,['-n'],{input:script,encoding:'utf8',windowsHide:true});
 assert.equal(checked.status,0,checked.stderr);
 assert.ok(script.length<64000&&script.includes('retained && service_projection && retained || exit 95'));
 assert.equal(script.match(/tmsh -q load sys config merge file/g).length,1);
 assert.doesNotMatch(script,/save sys config|modify sys provision|delete security bot-defense/);
 assert.notEqual(wafGraphFixture(),wafBindFixture());
 assert.throws(()=>wafGraphTarget(grant,'1',step));
 const current={...grant,wizardFixture:wafGraphScope('1',step,ref)};
 assert.equal(wafGraphTarget(current,'1',step),ref);
 assert.throws(()=>wafBindTarget(current,'1',step));
 assert.throws(()=>wafGraphTarget(current,'2',step));
 assert.throws(()=>wafGraphScope('1',step,{...ref,disposableCopy:false}));
 assert.throws(()=>wafGraphScope('1',step,{...ref,modules:'apm,ltm'}));
});
test('synthetic selected-field parser checks every service edge and stops on malformed output',()=>{
 const py=process.platform==='win32'?'python':'python3';
 const source=read('waf107-projection.sh').split(" -B -c '")[1].split("' 2>/dev/null")[0];
 function parse(input){
  const r=spawnSync(py,['-I','-S','-B','-c',source],{input,encoding:'utf8',windowsHide:true,timeout:10000});
  assert.ifError(r.error);
  if(r.status===0)assert.equal(r.stdout.trimEnd(),'GRAPH_OK');
  else assert.match(r.stdout,/^(?:GRAPH_CHECK [0-9]{1,3} [0-9]{1,3} [A-Za-z0-9._:/{} -]*\r?\n)?$/);
  return r.status;
 }
 const serviceView=service.change.replace(' load-balancing-mode round-robin }',' }\nltm pool /Common/qa_pool { load-balancing-mode round-robin }');
 const shape=serviceView.replaceAll('/Common/','').replaceAll(':8443',':pcsync-https')
  .replace(':80 ',':http ').replace('qa_default {','qa_default { ordinal 1')
  .replace('address 192.0.2.81 } qa_b','address 192.0.2.81 session monitor-enabled state down } qa_b');
 assert.equal(parse(serviceView),0);
 assert.equal(parse(shape),0);
 const published=shape.replace("controls {","status published last-modified 2026-12-01:11:00:17 controls {").replace("profiles {","profiles { ASM_qa_guard { }");
 assert.equal(parse(published),0);
 for(const bad of [published.replace("ASM_qa_guard","ASM_other"),published.replace("published","draft"),published.replace("2026-12-01:11:00:17","bad")])assert.notEqual(parse(bad),0);
 assert.equal(parse(shape.replace("asm enable","asm request enable").replace("ip-protocol tcp","ip-protocol tcp vs-index 3 creation-time 2026-12-01:11:00:17")),0);
 for(const [from,to] of [
  ['ip-protocol tcp','ip-protocol tcp translate-port disabled'],['serverssl','other'],['asm enable','asm disable'],['policy qa_guard','policy different'],
  ['first-match','best-match'],['address 192.0.2.81','address 192.0.2.82'],
  ['monitor https','monitor http'],['round-robin','ratio-member'],['qa_a:pcsync-https','qa_b:pcsync-https'],
  ['session monitor-enabled','session user-disabled'],['qa_b:pcsync-https','qa_b:443'],
  ['qa_service','Elsewhere/qa_service'],['.91:http','.90:http'],['pool qa_pool profiles','pool other profiles'],
  ['http { }','http { } /Common/http { }'],['serverside','clientside'],['websecurity','other'],
  ['qa_enforce { }','other { }'],['cookie','source_addr'],['automap','none'],['qa_a','qa_a\u0000']
 ]){
  const edited=shape.replace(from,to);
  assert.notEqual(edited,shape);
  assert.notEqual(parse(edited),0,from);
 }
 for(const bad of [shape+shape,shape.slice(0,-1),'warning\n'+shape,shape+' '.repeat(65536)+'\n'])
  assert.notEqual(parse(bad),0);
});

test('only the matching original-profile enrolled F5BIGIP1 copy is eligible',()=>{
 assert.equal(wafBindTarget(grant,'1',step),ref);
 assert.match(wafBindFixture(),/^[a-f0-9]{64}$/);
 for(const patch of [{scope:'waf94'},{moduleWorker:null},{platformTrial:null},{cleanup:false},
   {deploymentEnabled:true},{disposableCopies:true},{wizardFixture:wafBindFixture()},
   {references:[references[1],references[0]]},{moduleTrial:{...ref,boot:digest('another copy')}}])
  assert.throws(()=>wafBindTarget({...grant,...patch},'1',step));
 for(const patch of [{saved:digest('edited')},{target:references[1].target},{config:references[0].config},
   {point:references[1].point},{boot:references[0].boot}]){
  const copy={...ref,...patch};
  assert.throws(()=>wafBindTarget({...grant,moduleTrial:copy,wizardFixture:scope(copy)},'1',step));
 }
 for(const patch of [{modules:'apm,ltm'},{disposableCopy:false},{name:'F5BIGIP2'},{change:'other'}])
  assert.throws(()=>scope({...ref,...patch}));
 assert.throws(()=>wafBindTarget(grant,'2',step));
 assert.throws(()=>wafBindTarget(grant,'1','waf-mode'));
 assert.throws(()=>wafBindProgram(ref,'other'));
});

test('the scoped guest keeps the policy out of the committed file merge and validates both inverse stages',options,()=>{
 const script=wafBindProgram(ref),checked=spawnSync(bash,['-n'],{input:script,encoding:'utf8',windowsHide:true});
 assert.equal(checked.status,0,checked.stderr);
 assert.ok(script.length<64000&&!script.endsWith('\n'));
 assert.ok(script.includes("create='"+detached.change+"'"));
 assert.ok(script.includes('payload='+Buffer.from(detached.declaration).toString('base64')));
 assert.ok(script.includes('service_payload='+Buffer.from(service.change).toString('base64')));
 assert.ok(script.includes('remove_service=(' + service.rollback.split('\n').map(c=>"'"+c+"'").join(' ')+')'));
 assert.equal(script.match(/tmsh -q load sys config merge file/g).length,1);
 assert.match(script,/interactive_check 'delete asm policy \/Common\/qa_guard'/);
 assert.match(script,/interactive_check "\$\{remove_service\[@\]\}"/);
 assert.doesNotMatch(script,/save sys config|modify sys provision|delete security bot-defense/);
 assert.match(script,/return hashlib\.sha256\(json\.dumps\(policy, sort_keys=True/);
});
test('strict WASM and native preflight pin the exact offline REVIEW and validate both supplied inverse replays',
 {skip:!existsSync(nativePath)&&'Requires native reviewer'},async()=>await wafBindPreflight());

const mock=String.raw`
set -uo pipefail
umask 077
levels=asm,ltm
expected=old
digest(){ sha256sum | awk '{print $1}'; }
snapshot(){
 if [[ -e attached && ! -e detached ]];then echo service
 elif [[ -e created && ! -e removed ]];then echo policy
 else echo old;fi
}
unchanged_files(){ [[ ! -e drift ]]; }
owned(){
 [[ -e created && ! -e removed ]] && unchanged_files &&
  [[ ( $detached = yes && $(snapshot) = policy ) || ( $detached = no && $(snapshot) = service ) ]]
}
baseline(){ [[ $(snapshot) = old ]] && unchanged_files; }
guard_submission(){ [[ "$expected" = "$(snapshot)" ]] && unchanged_files; }
no_policies(){ [[ -e removed ]]; }
reconcile_asm(){ return 1; }
sleep(){ :; }
stat(){ echo "$EUID:600:1"; }
approved(){
 case "$1" in
  CREATE) [[ "$fault" != denied ]];;
  ATTACH) if [[ "$fault" = substitute ]];then echo bad >> "$tmp";fi;;
  DETACH) [[ "$fault" != disconnect ]] || return 1; if [[ "$fault" = drift ]];then touch drift;fi;;
  REMOVE) [[ -e detached ]];;
  *) return 1;;
 esac
}
interactive_check(){
 case "$*" in
  'delete asm policy /Common/qa_guard') [[ $(snapshot) = policy ]] || return 1;;
  "%{remove_service[*]}") [[ $(snapshot) = service && $fault != inverse ]] || return 1;;
  *) return 1;;
 esac
 echo CLEAN
}
mode_is(){
 [[ "$1" = disabled ]] || return 1
 if [[ $detached = no ]];then [[ "$fault" != blocking ]];fi
}
readback(){ mode_is "$1" && owned; }
check_export(){
 [[ "$1" = disabled ]] || return 1
 if [[ "$fault" = identity && $detached = no ]];then echo changed | digest
 elif [[ "$fault" = after && -e detached ]];then return 1
 else echo original | digest;fi
}
tmsh(){
 case "$*" in
  '-q list sys provision level') printf 'sys provision asm {\n level nominal\n}\nsys provision ltm {\n level nominal\n}\n';;
  '-q load sys config verify merge file '*) [[ "$fault" != verify || ! -e created ]];;
  "-q -c $create") echo create >> created;;
  '-q load sys config merge file '*) [[ $(digest <"$tmp") = "$service_hash" && -e created ]] || return 1
   echo attach >> attached; [[ "$fault" != partial ]];;
  '-q -c delete ltm virtual '*)
   local cmd undo=''
   for cmd in "%{remove_service[@]}";do undo+="$cmd; ";done
   [[ "$3" = "$undo" && ! -e removed ]] || return 1
   echo detach >> detached; [[ "$fault" != lost-detach ]];;
  '-q delete asm policy /Common/qa_guard') [[ $(snapshot) = policy ]] || return 1
   echo remove >> removed; [[ "$fault" != lost-remove ]];;
  *) return 99;;
 esac
}
`.replaceAll('%{','${');
function run(fault){
 const dir=mkdtempSync(join(tmpdir(),'waf-bind-'));
 try{
  const script=wafGraphProgram(ref);
  const segment=(a,b)=>script.slice(script.indexOf(a),script.indexOf(b,script.indexOf(a)));
  const input=['fault='+fault,segment('\nobjects=(', 'reconcile_asm(){'),mock,
   segment('\ncleanup(){','\n# Source in the isolated WAF fixture'),
   segment('\nnominal(){','\n# Only a detached explicit create'),
   script.slice(script.indexOf('# Only a detached explicit create'),script.lastIndexOf('\n)'))
    .replace(read('waf107-projection.sh'),'service_projection(){ [[ $fault != projection ]]; }')
    .replace('/var/tmp/studio-guard.','./studio-guard.')].join('\n');
  const r=spawnSync(bash,['--noprofile','--norc','-s'],{input,cwd:dir,encoding:'utf8',windowsHide:true,timeout:15000});
  assert.ifError(r.error);
  assert.equal(r.stderr,'',fault);
  const files=readdirSync(dir);
  assert.ok(files.every(file=>['created','attached','detached','removed','drift'].includes(file)),fault);
  const commands=[];
  for(const [name,action] of [['created','create'],['attached','attach'],['detached','detach'],['removed','remove']]){
   if(files.includes(name)){
    assert.equal(readFileSync(join(dir,name),'utf8'),action+'\n',fault);
    commands.push(action);
   }
  }
  return [r.status,r.stdout,commands.join(' ')];
 }finally{rmSync(dir,{recursive:true,force:true})}
}
test('synthetic service undo restores the exact detached policy before the policy is removed',options,()=>{
 assert.deepEqual(run('ok'),[0,['VERIFIED POLICY','TRANSPARENT DETACHED','VERIFIED SERVICE','VERIFIED SERVICE GRAPH','TRANSPARENT ATTACHED',
  'SERVICE INVERSE CLEAN','TRANSPARENT DETACHED','POLICY INVERSE CLEAN','RESTORED no',''].join('\n'),'create attach detach remove']);
});
test('a mode change, replacement, drift, refusal or uncertain delete never yields a completed observation',options,()=>{
 for(const [fault,actions] of Object.entries({
  denied:'',verify:'create remove',substitute:'create remove',drift:'create attach',inverse:'create attach',
  projection:'create attach detach remove',partial:'create attach detach remove',disconnect:'create attach detach remove',blocking:'create attach detach remove',
  identity:'create attach detach remove',after:'create attach detach remove', 'lost-detach':'create attach detach',
  'lost-remove':'create attach detach remove'
 })){
  const [code,out,actual]=run(fault);
  assert.notEqual(code,0,fault);
  assert.doesNotMatch(out,/RESTORED/,fault);
  assert.equal(actual,actions,fault);
 }
});

test('workflow94 checks the current grant throughout isolation and journals the result after release',async()=>{
 const subject=new URL('rc94-attended.mjs?waf-bind-test',import.meta.url).href;
 const state={digest,wafGraphFixture,wafGraphTarget,files:[]};
 const fake={
  'node:fs':'export const readFileSync=x=>{s.files.push(x.pathname);return x.pathname},lstatSync=()=>{},writeFileSync=()=>{throw Error()}',
  'node:os':'export const userInfo=()=>({homedir:"/test"})',
  '../lib/rc91-studio-policy.mjs':'export const trialGrant=()=>structuredClone(s.grant)',
  '../lib/rc88-saved-config.mjs':'export const sha=s.digest,verifyDirectory=()=>{},syncDir=()=>{},writePrivate=(f,b)=>s.log.push([f,JSON.parse(b).value])',
  '../scripts/rc94-audit.mjs':'export const sandboxClosure=()=>({activeSandboxHolds:0})',
  '../lib/rc94-admission.mjs':'export const poolImplementation=()=>"test"',
  './rc94-live.mjs':'export const recoveryCode=()=>"test"',
  './rc94-isolated.mjs':'export const connect=(_a,_b,_c,i)=>i,isolatedModule=(...args)=>s.guard(...args),isolated=()=>{throw Error()},isolatedCopy=isolated,observe=isolated',
  './waf107-bind.mjs':'export const wafGraphFixture=s.wafGraphFixture,wafGraphTarget=s.wafGraphTarget,wafBindTrial=(...args)=>s.exercise(...args)'
 };
 globalThis.waf107BindMock=state;
 const hooks=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(fake,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent('const s=globalThis.waf107BindMock;'+fake[name])};
  return next(name,ctx);
 }});
 try{
  const {exercise,trialCode}=await import(subject);
  const code=trialCode();
  for(const file of ['waf107-graph.mjs','waf107-projection.sh','waf107-receipt.mjs','waf-107-split-1.json','waf-107-split-2.json','waf107-bind.mjs','waf107-bind.sh','waf107-mode.mjs','waf107-split.mjs','attended-waf-export.sh'])
   assert.ok(state.files.some(name=>name.endsWith('/'+file)));
  const actions=['BEGIN','CREATE','ATTACH','DETACH','REMOVE','RESTORED no'];
  state.guard=async(link,index,copy,phase,work)=>{
   assert.deepEqual([link,index,copy,phase],[0,0,ref,'guard']);
   const result=await work('mock','client',async()=>{
    if(state.fault==='lost')state.grant.code=digest('changed');
   });
   assert.ok(state.log.every(([name])=>!name.endsWith('-result.json')));
   if(state.fault==='release')throw Error('release');
   return result;
  };
  state.exercise=async(guest,permit,copy)=>{
   assert.deepEqual([guest,copy],['mock',ref]);
   for(const action of actions)assert.equal(await permit(action),true);
   return {scope:wafGraphFixture(),fixedGraphRollbackVerified:true,selectedFieldsVerified:state.fault!=='unread',status:'RESTORED',enforcementModes:Array(3).fill('transparent'),reconciled:false,
    postStateInverses:['CLEAN','CLEAN'],policyUnchanged:true,cleanup:state.fault!=='dirty',disposableCopy:true,productionApproved:false,
    deploymentEnabled:false,strictService:'REVIEW',offlineRollbackVerified:false,trafficVerified:false};
  };
  function run(fault,side='1'){
   state.grant=structuredClone({...grant,wizardFixture:fault==='old'?grant.wizardFixture:wafGraphScope('1',step,ref),code,expires:Date.now()+(fault==='expired'?500:1200000)});
   state.log=[];state.fault=fault;
   return exercise('workflow94',null,null,null,step,side);
  }
  await run();
  assert.deepEqual(state.log.slice(1,-1).map(([,row])=>row.action),actions);
  assert.match(state.log.at(-1)[0],/-result\.json$/);
  for(const fault of ['expired','lost','dirty','release','unread','old']){
   await assert.rejects(run(fault));
   assert.ok(state.log.every(([name])=>!name.endsWith('-result.json')));
  }
  await assert.rejects(run(null,'2'));
  assert.equal(state.log.length,0);
 }finally{hooks.deregister();delete globalThis.waf107BindMock}
});
