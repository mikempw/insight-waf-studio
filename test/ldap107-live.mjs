// Disposable APM/LTM copies only. One fixed unattached credential placeholder
// merge and deletion. This has no directory service, caller parameter or bind.
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {openGuest} from '../lib/plan-runtime.mjs';
import {submitProgram} from '../lib/live-verify.mjs';

const check=ok=>{if(!ok)throw Error('LDAP_COPY_UNCONFIRMED')};
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=data=>createHash('sha256').update(data).digest('hex');
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const version='17.5.1.6',build='0.0.25',modules='apm,ltm';
const template='b35e398a099b1ddb3bc44e65ccd6a9cbfb82a55bdec3326e238125e0e9307a90';
const inverse=hash('delete apm aaa ldap /Common/qa_ldap');
const probe=read('../offline/src/probe.sh');
const checks=read('../offline/src/interactive.sh')
 .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
 .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
const lock=read('../lib/live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
 .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null")
 .replace('guard_submission(){','guard_snapshot(){');
const commit=submitProgram().replace('commit_priority() (','commit_ldap() (')
 .replace('guard_submission && send_line','guard_submission "$@" && send_line');
const main=read('ldap107-live.sh').replace('@HELPER@',()=>quote(read('ldap107-private.py')))
 .replace('@PROJECT@',()=>quote(read('ldap107-read.py')));
const body=[checks,lock,commit,'(',main,')'].join('\n');
export function ldapFixture107(){
 check(!arguments.length&&commit.includes('guard_submission "$@" && send_line')&&
  main.includes(template)&&body.includes('guard_snapshot(){')&&!body.includes('@HELPER@')&&
  !/save sys config|modify sys provision|create apm aaa ldap|mktemp |\/var\/tmp\//.test(body));
 const raw=read('../evidence/remedy-107-exact.json');
 check(hash(raw)==='c368a3a1d9a43370d116aa1c95eeac629c9112d5666b8e240699a3b9ebafd31f');
 const r=JSON.parse(raw);
 check(r.version==='1.07'&&r.baselineMatched&&r.managementRestored&&r.results.length===2&&
  r.results.every((v,i)=>v.result==='OBSERVED'&&v.status==='DISCARDED'&&v.validationOnly===true&&
   v.productionApproved===false&&v.version===version&&v.build===build&&v.modules===['asm,ltm',modules][i]&&
   same(v.checks.filter(x=>x.id==='ldap-merge'||x.id==='ldap-bind-merge'),
    [{id:'ldap-merge',merge:'REJECTED 01071176:3'},{id:'ldap-bind-merge',merge:'ACCEPTED'}])));
 return hash(JSON.stringify(['107/isolated-ldap',version,build,modules,template,inverse,hash(raw),hash(probe),hash(body)]));
}
function reference(ref,slot,copy){
 check(ref&&Object.getPrototypeOf(ref)===Object.prototype);
 const {target,boot,config,point,running,saved}=ref;
 check([target,boot,config,point,running,saved].every(hex)&&same(ref,{
  name:'F5BIGIP'+slot,modules:copy||slot===2?modules:'asm,ltm',target,boot,config,point,running,saved,
  ...copy&&{disposableCopy:true}
 }));
}
export function ldapScope107(side,step,ref){
 check(arguments.length===3&&['1','2'].includes(side)&&step==='ldap-copy');
 reference(ref,+side,true);
 return hash(JSON.stringify(['107/apm-ldap-copy',side,step,ref,ldapFixture107()]));
}
export function ldapTarget107(grant,side,step){
 check(arguments.length===3&&grant?.scope==='workflow94'&&grant.deploymentEnabled===false&&
  grant.disposableCopies===false&&!['moduleWorker','platformTrial','cleanup'].some(k=>Object.hasOwn(grant,k)));
 const {references,moduleTrial:ref}=grant;
 check(grant.wizardFixture===ldapScope107(side,step,ref)&&Array.isArray(references)&&references.length===2);
 reference(references[0],1,false);
 reference(references[1],2,false);
 for(const key of ['target','boot','config','point'])check(references[0][key]!==references[1][key]);
 for(const key of ['boot','config','point'])check(references.every(r=>r[key]!==ref[key]));
 const original=references[+side-1];
 check(ref.target===original.target&&(side==='2'?ref.saved===original.saved:ref.running!==original.running));
 return ref;
}
export function ldapProgram107(ref){
 check(arguments.length===1);
 ldapScope107(ref.name.slice(-1),'ldap-copy',ref);
 return [probe,'boot='+ref.boot,'running='+ref.running,'saved='+ref.saved,body].join('\n');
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
export async function ldapTrial107(guest,confirm,reference){
 check(arguments.length===3&&process.platform==='linux'&&typeof confirm==='function');
 const [args,ref]=structuredClone([guest,reference]),program=ldapProgram107(ref);
 const identity=transport(args,ref.target),key=hash(JSON.stringify([ref.target,ref.boot,ref.point]));
 check(!used.has(key));used.add(key);
 const permit=async action=>{
  check(await confirm(action)===true&&same([args,ref],[guest,reference])&&same(identity,transport(args,ref.target)));
 };
 await permit('BEGIN');
 const child=openGuest(args,program),closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const expect=async label=>{
  const got=(await lines.next()).value;
  if(typeof got==="string"&&/^LDAP_CHECK (?:local|namespace|root|profile|guard|helper [0-9]{1,3})$/.test(got))console.error(got);
  check(got===label);
 };
 try{
  await expect('READY CREATE');await permit('CREATE');child.stdin.write('CREATE\n');
  await expect('READBACK');await expect('INVERSE CLEAN');
  await expect('READY REMOVE');await permit('REMOVE');child.stdin.end('REMOVE\n');
  await expect('RESTORED');check((await lines.next()).done&&(await closed)[0]===0);
  await permit('RESTORED');
  return {result:'OBSERVED',status:'RESTORED',scope:ldapFixture107(),version,build,modules,
   family:'ldap-copy',method:'tmsh-merge',template,inverse,postStateInverse:'CLEAN',
   missingBind:'REJECTED 01071176:3',encryptedMarkerObserved:true,cleanup:true,disposableCopy:true,
   applianceLoggingVerified:false,authenticationVerified:false,offlineRollbackVerified:false,
   serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  const [code]=await closed;
  if(code!==0)console.error("LDAP trial unconfirmed",Number.isInteger(code)?code:"transport");
 }
}
