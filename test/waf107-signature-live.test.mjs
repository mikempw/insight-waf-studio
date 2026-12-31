import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
// Offline only. Simulated appliance state, private export checks and
// controller frames cannot produce a live receipt.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

import {createHash} from 'node:crypto';
import {wafSignatureFixture,wafSignatureScope,wafSignatureTarget,wafSignatureProgram} from './waf107-signature-live.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
const bash=process.platform==='win32'?join(process.env.ProgramFiles,'Git/bin/bash.exe'):'/bin/bash';
const options={skip:!existsSync(bash)&&'Requires Bash'};
const step='waf-signature',fixture=wafSignatureFixture();
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('192.0.2.'+(i+1)),boot:hash('boot'+i),saved:hash('saved'+i),running:hash('run'+i),
 config:hash('cfg'+i),point:hash('point'+i)}));
const copy=i=>({...references[i],disposableCopy:true,modules:'asm,ltm',
 boot:hash('copy'+i),config:hash('disk'+i),point:hash('snapshot'+i),running:hash('copy running'+i),
 saved:i===1?hash('post provisioning'):references[0].saved});
for(const i of [0,1])test('slot '+(i+1)+' only accepts a bound disposable ASM/LTM copy, never an origin or merge permit',()=>{
 const side=String(i+1),ref=copy(i);
 const grantFor=r=>({scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,
  moduleTrial:r,wizardFixture:wafSignatureScope(side,step,r)});
 const grant=grantFor(ref);
 assert.equal(wafSignatureTarget(grant,side,step),ref);
 for(const other of ['waf-policy','waf-mode','waf-split','listener-lifecycle'])assert.throws(()=>wafSignatureTarget(grant,side,other));
 for(const patch of [{scope:'wafcopy94'},{moduleWorker:null},{platformTrial:null},{cleanup:false},
  {deploymentEnabled:true},{disposableCopies:true},{wizardFixture:fixture},{references:references.toReversed()},
  {moduleTrial:{...ref,saved:hash('substituted')}}])assert.throws(()=>wafSignatureTarget({...grant,...patch},side,step));
 for(const patch of [{target:references[1-i].target},{point:references[1-i].point},{boot:references[i].boot},
  {config:references[i].config},i?{running:references[i].running}:{saved:hash('other')}])
  assert.throws(()=>wafSignatureTarget(grantFor({...ref,...patch}),side,step));
 for(const patch of [{modules:'apm,ltm'},{modules:'apm,asm,ltm'},{disposableCopy:false},{mode:'enabled'}])
  assert.throws(()=>wafSignatureProgram({...ref,...patch}));
 assert.throws(()=>wafSignatureProgram(ref,"edited"));
});

const script=wafSignatureProgram(copy(1));
const payload=script.match(/\npayload=([A-Za-z0-9+/=]+)\n/)[1];
const declaration=Buffer.from(payload,'base64').toString('utf8');
test('only one fixed new-policy import with local read-only vendor and rule metadata checks',options,()=>{
 const parsed=spawnSync(bash,['-n'],{input:script,encoding:'utf8',windowsHide:true});
 assert.equal(parsed.status,0,parsed.stderr);
 assert.ok(script.length<64000&&script.includes('declaration='+hash(declaration)));
 assert.equal(script.match(/tmsh -q load asm policy/g).length,1);
 assert.ok(script.includes('tmsh -q load asm policy /Common/qa_guard file "$tmp"'));
 assert.ok(script.includes("interactive_check 'delete asm policy /Common/qa_guard'"));
 assert.ok(script.includes('[helper,"-X","GET",path]'));
 assert.doesNotMatch(script,/save sys config|modify sys provision|delete security bot-defense|publish asm policy|create asm policy|load asm policy .*overwrite/);
 assert.deepEqual(JSON.parse(declaration).policy.signatures,[{signatureId:200104718,enabled:true,performStaging:false}]);
});
const mock=String.raw`
set -uo pipefail
umask 077
levels=asm,ltm
detached=yes
expected=old
mode_now=enabled
digest(){ sha256sum | awk '{print $1}'; }
snapshot(){ if [[ -e created && ! -e removed ]];then echo new;else echo old;fi; }
unchanged_files(){ [[ ! -e drift ]]; }
owned(){ [[ -e created && ! -e removed && ! -e drift ]]; }
baseline(){ [[ ! -e created || -e removed ]] && unchanged_files && [[ ! -e residue ]]; }
guard_submission(){ [[ "$expected" = "$(snapshot)" ]] && unchanged_files; }
no_policies(){ [[ -e removed ]]; }
reconcile_asm(){ return 1; }
sig_help(){ [[ $fault != help ]]; }
sig_inventory(){
 if [[ $1 = before ]];then vendor_marker='VENDOR 3';[[ $fault != absent ]]
 else [[ $fault != effective ]];fi
}
sleep(){ :; }
stat(){ echo "$EUID:600:1"; }
approved(){
 case "$1" in
  IMPORT) [[ "$fault" != denied ]] || return 1; if [[ "$fault" = substitute ]];then echo bad >>"$tmp";fi ;;
  REMOVE) [[ "$fault" != interrupted ]] || return 1; if [[ "$fault" = drift ]];then touch drift;fi ;;
  *) return 1 ;;
 esac
}
interactive_check(){
 [[ $# = 1 && "$1" = 'delete asm policy /Common/qa_guard' && -f created && ! -e removed && $fault != inverse ]] || return 1
 echo CLEAN
}
readback(){ [[ "$1" = "$mode_now" && "$fault" != read ]] && owned; }
check_export(){
 [[ "$1" = "$mode_now" && "$fault" != export ]] || return 1
 if [[ "$fault" = unstable ]];then mode_now=disabled;fi
}
tmsh(){
 case "$*" in
  '-q list sys provision level')
   printf 'sys provision asm {\n level nominal\n}\nsys provision ltm {\n level nominal\n}\n'
   if [[ $fault != missing ]];then
    if [[ $fault = extra ]];then echo 'sys provision apm {';echo ' level nominal';echo '}'
    else printf 'sys provision apm {\n level none\n}\n';fi
   fi ;;
  '-q load sys config verify merge file '*) [[ "$fault" != verify && $(digest <"$tmp") = "$declaration" ]] ;;
  '-q load asm policy /Common/qa_guard file '*)
   [[ ! -e created && $(digest <"$tmp") = "$declaration" ]] || return 1; echo created >>created
   if [[ $fault = warning ]];then echo warning;fi
   [[ "$fault" != lost-create ]] ;;
  '-q list asm policy /Common/qa_guard blocking-mode')
   printf 'asm policy qa_guard {\n blocking-mode %s\n}\n' "$mode_now" ;;
  '-q delete asm policy /Common/qa_guard')
   echo removed >>removed;if [[ $fault = residue ]];then touch residue;fi;[[ "$fault" != lost-delete ]] ;;
  *) return 99 ;;
 esac
}
if [[ "$fault" = blocking ]];then mode_now=disabled;fi
`;
function exercise(fault){
 const cwd=mkdtempSync(join(tmpdir(),'waf-signature-'));
 try{
  const start=script.indexOf('\nnominal(){'),end=script.indexOf('\n# Fixed isolated-copy trial');
  assert.ok(start>0&&start<end);
  const input=['fault='+fault,'declaration='+hash(declaration),'payload='+Buffer.from(declaration).toString('base64'),
   mock,script.slice(start,end),script.slice(script.indexOf('sig_finish(){'),script.lastIndexOf('\n)')).replace('/var/tmp/studio-guard.','./studio-guard.')].join('\n');
  const r=spawnSync(bash,['--noprofile','--norc','-s'],{input,cwd,encoding:'utf8',windowsHide:true,timeout:18000});
  assert.ifError(r.error);
  assert.equal(r.stderr,'',fault);
  const files=readdirSync(cwd);
  assert.ok(files.every(f=>['created','removed','drift','residue'].includes(f)),fault);
  for(const name of ['created','removed'])if(files.includes(name))assert.equal(readFileSync(join(cwd,name),'utf8'),name+'\n');
  return [r.status,r.stdout,files.includes('created'),files.includes('removed')];
 }finally{rmSync(cwd,{recursive:true,force:true})}
}
test('isolated import, effective checks and verified parent-only reversal',options,()=>{
 assert.deepEqual(exercise('ok'),[0,'VENDOR 3\nSIGNATURE MATCHED\nINVERSE CLEAN\nRESTORED no\n',true,true]);
});
const py=process.platform==='win32'?'python':'python3';
function local(source,input,args=[]){
 const r=spawnSync(py,['-I','-S','-B','-c',source,...args],{input,encoding:'utf8',timeout:5000,windowsHide:true});
 assert.ifError(r.error);
 return r;
}
test('on-box help parser distinguishes load file from save json-file with ANSI text',()=>{
 const parser=script.split("python3 -I -S -B -c '")[1].split("' <<<")[0];
 assert.equal(local(parser,'\x1b[1mload\x1b[22m policy [name]\n file [filename]\x1b[0m').stdout.trim(),'SUPPORTED');
 assert.equal(local(parser,'load policy my_asm_policy overwrite file /tmp/my_asm_policy.plc').stdout.trim(),'SUPPORTED');
 for(const help of ['save policy [name] json-file [filename]','load policy [name] save policy [name] file [filename]','load policy [name] json-file [filename]'])
  assert.notEqual(local(parser,help).status,0);
});
test('read-only metadata join requires exactly the selected installed vendor and policy state',()=>{
 // Replace the only subprocess call before running the parser. No process,
 // credentials, endpoint or real inventory are available to the child.
 const parser=script.split("python3 -I -S -B -c '")[2].split("' \"$view\"")[0];
 const call='subprocess.check_output([helper,"-X","GET",path],timeout=12,stderr=subprocess.DEVNULL)';
 assert.equal(parser.split(call).length,2);
 const source=parser.replace('import json,re,subprocess,sys','import json,re,sys\nfixtures=json.load(sys.stdin)').replace(call,
  'json.dumps(fixtures[path.split("?")[0]]).encode("ascii")');
 assert.doesNotMatch(source,/subprocess|os\.system|socket/);
 const feed=(fault=()=>{})=>{
  const vendor={id:'sig',signatureId:200104718,isUserDefined:false,revision:'3'};
  const policy={id:'policy_1',partition:'Common',name:'qa_guard',enforcementMode:'blocking',virtualServers:[]};
  const rule={signatureReference:{link:'https://localhost/mgmt/tm/asm/signatures/sig'},inPolicy:true,enabled:true,
   performStaging:false,alarm:true,block:true};
  const page=o=>({totalItems:1,items:[o]});
  const data={'/tm/asm/signatures':page(vendor),'/tm/asm/policies':page(policy),'/tm/asm/policies/policy_1/signatures':page(rule)};
  fault(vendor,policy,rule,data);
  return JSON.stringify(data);
 };
 const after=['after','/usr/bin/restcurl'];
 for(const view of ['before','after'])assert.equal(local(source,feed(),[view,after[1]]).stdout.trim(),'VENDOR 3');
 assert.equal(local(source,feed((v,p,r)=>delete r.inPolicy),after).stdout.trim(),'VENDOR 3');
 const page=d=>d['/tm/asm/policies/policy_1/signatures'];
 const sibling=(v,p,r,d)=>{const t=page(d);t.totalItems++;t.items.unshift({signatureReference:{link:'/mgmt/tm/asm/signatures/neighbor'}})};
 assert.equal(local(source,feed(sibling),after).stdout.trim(),'VENDOR 3');
 for(const alter of [
  (v,p,r,d)=>{sibling(v,p,r,d);page(d).items[0]=r},
  (v,p,r,d)=>{page(d).nextLink='https://example.invalid'},
  v=>v.isUserDefined=true,v=>delete v.revision,v=>v.signatureId=200000002,(v,p)=>p.id='other/target',
  (v,p)=>p.virtualServers=['listener'],(v,p)=>p.name='other',(v,p,r)=>r.performStaging=true,
  (v,p,r)=>r.inPolicy='false',(v,p,r)=>r.signatureId=200000002,(v,p,r)=>r.revision='2',
  (v,p,r)=>delete r.signatureReference,(v,p,r)=>r.signatureReference.link='https://example.invalid/sig',
  (v,p,r,d)=>d['/tm/asm/signatures'].totalItems=2,(v,p,r,d)=>d['/tm/asm/signatures'].nextLink='other'
 ])assert.notEqual(local(source,feed(alter),after).status,0,String(alter));
});
test('strict exported policy projection requires the explicit target, enabled state, mode and staging flags',()=>{
 const parser=script.split("<<'PY' 2>/dev/null\n")[1].split('\nPY\n')[0];
 const source=parser.slice(0,parser.indexOf('    limit = 16'))+
  '    root=json.loads(sys.stdin.read(),object_pairs_hook=unique)\n'+parser.slice(parser.indexOf('    # Reject escaped'));
 assert.doesNotMatch(source,/os\.open|os\.lstat/);
 const check=alter=>{
  const doc=JSON.parse(declaration);
  doc.policy.signatures[0].inPolicy='true';
  alter?.(doc.policy,doc.policy.signatures[0]);
  return local(source,JSON.stringify(doc),['unused','enabled']);
 };
 assert.equal(check().stdout.trim(),'CHECKED');
 // REST independently proves policy membership even when the exporter omits it.
 assert.equal(check((p,r)=>delete r.inPolicy).stdout.trim(),'CHECKED');
 assert.equal(check((p,r)=>r.enabled=false).stdout.trim(),'FIELDS T - YFFMM');
 for(const alter of [
  p=>p.enforcementMode='transparent',p=>p.partition='Tenant',p=>delete p.signatures,
  p=>p['signature-settings'].signatureStaging=false,
  (p,r)=>r.enabled=false,(p,r)=>r.performStaging=true,(p,r)=>r.inPolicy=false,
  (p,r)=>r.signatureId=200000002,(p,r)=>p.signatures.push(r),(p,r)=>r.$ref='other'
 ])assert.notEqual(check(alter).status,0,String(alter));
});
test('missing catalog, drift, inverse refusal, import failures and lost replies stay held',options,()=>{
 for(const fault of ['denied','substitute','help','absent','missing','extra','export','unstable','read','effective',
  'interrupted','warning','lost-create','lost-delete','drift','inverse','blocking','residue']){
  const [status,output,created,removed]=exercise(fault);
  const wrote=!['denied','substitute','help','absent','missing','extra'].includes(fault);
  assert.notEqual(status,0,fault);
  assert.doesNotMatch(output,/RESTORED/,fault);
  assert.equal(created,wrote,fault);
  assert.equal(removed,wrote&&!['drift','inverse'].includes(fault),fault);
 }
});

// Only synthetic streams are reachable from this module instance.
let frame;
const bindings={
 stat:path=>({dev:1,ino:path,uid:9,mode:384,isSocket:()=>true}),
 openGuest(args,program){
  assert.equal(program,wafSignatureProgram(frame.ref));
  frame.started=true;
  const child=new EventEmitter();
  child.stdout=new PassThrough();
  child.stdout.write((frame.vendor??'VENDOR 3')+'\n');
  child.stdin=new Writable({write(chunk,_,cb){
   const action=chunk.toString().trim();
   frame.writes.push(action);
   if(action==='IMPORT')child.stdout.write((frame.mode??'SIGNATURE MATCHED')+'\n'+(frame.inverse??'INVERSE CLEAN')+'\n');
   cb();
  },final(cb){
   child.stdout.end('RESTORED '+(frame.reconciled?'yes':'no')+'\n'+(frame.trailing?'unexpected\n':''));
   setImmediate(()=>child.emit('close',frame.status??0));
   cb();
  }});
  return child;
 }
};
const target=new URL('waf107-signature-live.mjs?synthetic',import.meta.url).href;
const responses={
 'node:fs':'export {readFileSync} from "node:fs";export const realpathSync=x=>x,lstatSync=globalThis.waf107Frames.stat',
 '../lib/plan-runtime.mjs':'export const openGuest=globalThis.waf107Frames.openGuest',
};
globalThis.waf107Frames=bindings;
const hooks=registerHooks({
 resolve(name,ctx,next){
  if(ctx.parentURL===target&&Object.hasOwn(responses,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(responses[name])};
  return next(name,ctx);
 },
 load(url,ctx,next){
  const out=next(url,ctx);
  return url===target?{...out,source:"const process={platform:'linux',getuid:()=>9};const console={error(){}};\n"+out.source}:out;
 }
});
const {wafSignatureTrial}=await import('./waf107-signature-live.mjs?synthetic').finally(()=>{
 hooks.deregister();delete globalThis.waf107Frames;
});
let sequence=0;
function simulate(i,options={}){
 frame={guards:[],writes:[],ref:{...copy(i),point:hash('trial'+(++sequence))},...options};
 const args=['-T','-F','/dev/null','-S','/fixture/control','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+(i+1)];
 return wafSignatureTrial(args,async action=>{
  frame.guards.push(action);
  if(frame.swap===action)args[4]='/fixture/other';
  return frame.deny!==action;
 },frame.ref);
}

test('only confirmed signature import and complete reversal can produce a trial summary',async()=>{
 for(const i of [0,1]){
  const summary=await simulate(i);
  assert.deepEqual(frame.guards,['BEGIN','IMPORT','REMOVE','RESTORED no']);
  assert.deepEqual(frame.writes,['IMPORT','REMOVE']);
  assert.equal(summary.scope,fixture);
  assert.equal(summary.proposal,hash(declaration));
  assert.equal(summary.inverse,hash('delete asm policy /Common/qa_guard'));
  assert.equal(summary.revision,'3');
  assert.equal(summary.postStateInverse,'CLEAN');
  assert.equal(summary.selectedFieldsVerified,true);
  for(const flag of ['serviceAttached','offlineRollbackVerified','policyContentVerified','trafficVerified','productionApproved','deploymentEnabled'])
   assert.equal(summary[flag],false);
  assert.doesNotMatch(JSON.stringify(summary),/qa_guard|fixture|192\.0\.2/);
  await assert.rejects(simulate(i,{ref:frame.ref}));
  assert.ok(!frame.started);
 }
 for(const patch of [{vendor:'HOLD VENDOR'},{vendor:'VENDOR 03'},{mode:'HOLD EXPORT'},{mode:'HOLD EFFECTIVE'},
  {mode:'HOLD IMPORT'},{inverse:'INVERSE FAILED'},{deny:'BEGIN'},{deny:'IMPORT'},{deny:'REMOVE'},{deny:'RESTORED no'},
  {swap:'IMPORT'},{swap:'REMOVE'},{status:97},{trailing:true},{reconciled:true}]){
  await assert.rejects(simulate(1,patch));
  if(patch.deny||patch.swap)assert.ok(!frame.writes.includes(patch.deny??patch.swap));
  if(patch.vendor)assert.deepEqual(frame.writes,[]);
 }
});
