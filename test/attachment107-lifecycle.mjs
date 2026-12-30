// One return-only rule and one empty HTTP listener on a reserved copy.
// No HTTP address, TMSH text or response data comes from the caller.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {isIPv4} from 'node:net';
import {createInterface} from 'node:readline';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {rule107,ruleInventory} from '../lib/rule107-inventory.mjs';
import {validatedProbe} from '../lib/validation-probe107.mjs';
import {priority} from './rc32-live.mjs';
import {controllerUndo} from './rc49-service.mjs';
import {attachmentInventory} from './attachment107-inventory.mjs';
import {attachmentSamples} from './attachment107-http.mjs';
import {attachmentScope} from './attachment107-grant.mjs';

const check=x=>{if(!x)throw Error('ATTACHMENT_UNCONFIRMED')};
const read=f=>readFileSync(new URL(f,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
const forward='modify ltm virtual /Common/qa_vip rules { /Common/qa_rule }';
const inverse='modify ltm virtual /Common/qa_vip rules none';
const setup=priority.map(s=>s.replace(/ tag 329[01] /,' '));
const lock=read('../lib/live-guard.sh').split('commit_current(){')[0];
const body=read('attachment107-lifecycle.sh').replace('# MERGE_RULE',()=>read('file107-merge.sh'));
const submit=submitProgram().replace('commit_priority() (','commit_attachment() (')
 .replace('guard_submission && send_line','guard_submission "$@" && send_line');
const actions=Object.freeze(['RULE',...setup.map((_,i)=>'SETUP'+i),'HTTP BEFORE','ATTACH','HTTP ATTACHED','DETACH',
 'HTTP DETACHED',...controllerUndo.map((_,i)=>'CLEANUP'+i),'REMOVE']);
export function attachmentFixture(){
 check(!arguments.length&&setup.length===8&&controllerUndo.length===8&&
  setup[7].includes('/Common/http { context all }')&&!setup[7].includes('rules')&&
  submit.includes('guard_submission "$@" && send_line')&&body.includes('merge_fixed || exit 86'));
 return hash(JSON.stringify(['107/attachment',setup,controllerUndo,rule107,forward,inverse,actions,
  ...[body,lock,submit,validatedProbe(),attachmentInventory(),ruleInventory(),read('attachment107-http.mjs')].map(hash)]));
}
export function attachmentProgram(ref){
 check(arguments.length===1);
 attachmentScope(ref.name.slice(-1),'attachment-lifecycle',ref,attachmentFixture());
 const probe=validatedProbe().replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 return ['set -o pipefail','boot='+ref.boot,'running='+ref.running,'saved='+ref.saved,'modules='+ref.modules,
  'create='+hash(rule107.merge),'object='+quote(rule107.key),'remove='+quote(rule107.undo),
  'payload='+Buffer.from(rule107.merge).toString('base64'),'attach='+quote(forward),'detach='+quote(inverse),
  'setup=('+setup.map(quote).join(' ')+')','teardown=('+controllerUndo.map(quote).join(' ')+')',
  lock,probe,submit,ruleInventory(),attachmentInventory(),body].join('\n');
}
function host(args){
 check(Array.isArray(args)&&typeof args[8]==='string');
 const host=args[8].slice(5),socket=args[4];
 check(isIPv4(host)&&same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host]));
 const st=lstatSync(socket);
 check(realpathSync(socket)===socket&&st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 return host;
}
const used=new Set();
export async function attachmentLifecycle(guest,client,confirm,ref){
 check(arguments.length===4&&process.platform==='linux'&&typeof confirm==='function');
 const [args,observer,copy]=structuredClone([guest,client,ref]);
 const target=host(args),script=attachmentProgram(copy);
 check(hash(target)===copy.target&&host(observer)!==target&&observer[4]!==args[4]);
 const key=hash(JSON.stringify([copy.target,copy.boot,copy.point]));
 check(!used.has(key));used.add(key);
 const permit=async action=>{
  check(await confirm(action)===true&&same([args,observer,copy],[guest,client,ref]));
 };
 await permit('BEGIN');
 const child=spawn('/usr/bin/ssh',[...args,'bash -c '+quote(script)],{stdio:['pipe','pipe','ignore'],timeout:810000});
 child.stdin.on('error',()=>{});
 const closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 const events=[],samples=[];
 let complete=false;
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&first.split(' ')[5]===copy.running);
  for(const action of actions){
   const http=action.startsWith('HTTP ');
   check(await next()===(http?action:'READY '+action));
   await permit(action);
   if(http){
    samples.push(await attachmentSamples(observer));
    await permit('CONFIRMED '+action);
   }
   events.push(action);
   child.stdin.write((http?'PASSED '+action.slice(5):'SUBMIT '+action)+'\n');
  }
  child.stdin.end();
  check(await next()==='RESTORED'&&(await lines.next()).done&&(await closed)[0]===0);
  await permit('RESTORED');complete=true;
  return {result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:copy.modules,
   scope:attachmentFixture(),forward:hash(forward),inverse:hash(inverse),rule:hash(rule107.merge),
   events,samples,postStateInverse:'CLEAN',ruleRetained:true,cleanup:true,disposableCopy:true,
   productionApproved:false,deploymentEnabled:false};
 }finally{
  child.stdin.end();
  const [status]=await closed;
  if(!complete)console.error('Attachment unconfirmed',events.length,Number.isInteger(status)?status:'transport');
 }
}
