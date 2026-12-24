import {additionCases82} from './rc82-additions.mjs';
import {networkCases82} from './rc82-network.mjs';
import {profileCases} from './rc81-profiles.mjs';
import {checkedEditorCases} from './rc80-editor.mjs';
import {resumeCases,checkpointCases} from './rc72-resume.mjs';
import {inverses} from './rc70-inverse.mjs';
import {services,modelServices} from './rc63-services.mjs';
// Fixed, attended validate-only transactions. Never transmit inbound commands.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createHash} from 'node:crypto';
import {createInterface} from 'node:readline';
import assert from 'node:assert/strict';
import {dual} from './rc29-network.mjs';
import {recoveryTable,autoDual,autoTls} from './rc29-rehearsal.mjs';
import {preflight} from './ve-qualification.mjs';

const sha=data=>createHash('sha256').update(data).digest('hex');
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";

export function batches(){
 const all=[];
 for(const commands of [autoDual,autoTls]){
  const table=recoveryTable(commands);
  // HTTP and TLS have the same first seven steps.
  for(let n=commands===autoDual?1:commands.length;n<=commands.length;n++){
   const prefix=commands.slice(0,n);
   all.push(prefix,[...prefix,...table[n]]);
  }
 }
 return all;
}
const rows=service=>service==='additions82'?additionCases82():service==='network82'?networkCases82():service==='profiles81'?profileCases():service==='editor80'?checkedEditorCases():service==='checkpoint72'?checkpointCases():service==='resume72'?resumeCases():service==='inverse70'?inverses():services();
function fixedBatches(service){
 return service?rows(service).map(s=>s.commands):batches();
}
export function prefixScript(probe,service=false){
 const lines=fixedBatches(service).map((cmds,i)=>'check '+(i+1)+' '+cmds.map(quote).join(' '));
 return probe.replace('echo SUBMIT;', 'if [[ "$prompt" == *01070061* ]]; then echo TAG_01070061; elif [[ "$prompt" =~ ([0-9a-f]{8}):[0-9]+: ]]; then printf "MCPD_%s" "${BASH_REMATCH[1]}"; if [[ "$prompt" = *01070295* && "$prompt" = *"Default system profile"* ]]; then echo _DEFAULT_PROFILE; elif [[ "$prompt" = *01070088* && "$prompt" = *"object name"* ]]; then echo _NAME; elif [[ "$prompt" = *interface* ]]; then echo _INTERFACE; elif [[ "$prompt" = *VLAN* || "$prompt" = *vlan* ]]; then echo _VLAN; fi; else echo SUBMIT; fi;')+`
set -eo pipefail
unset LC_ALL
[[ "$mode" = PTY && "$first" = '17.5.1.6 0.0.25 nominal Standalone '* ]]
objects=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list net route recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive')
[ -z "$objects" ]
modules=$(tmsh -q list sys provision level|awk '$1=="sys"{m=$3}$1=="level"&&$2!="none"{print m}'|sort|paste -sd,)
[[ "$modules" = asm,ltm || "$modules" = apm,ltm ]]
echo "$modules"
scoped_ltm | base64 -w0
echo
read -r -t 40 permit
[ "$permit" = VALIDATE ]
check(){
 local index="$1" result
 shift
 [ "$(snapshot)" = "$first" ]
 result=$(interactive_check "$@") || {
  if [[ "$index" = control && "$result" = TAG_01070061 ]]; then
   [ "$(snapshot)" = "$first" ]
   echo TAG_01070061
   return 0
  fi
  [ "$(snapshot)" = "$first" ]
  echo "FAILED $index $result"; exit 82
 }
 [ "$result" = CLEAN ]
 [ "$(snapshot)" = "$first" ]
 echo "CLEAN $index"
}
check control ${[dual[0],...recoveryTable()[1]].map(quote).join(' ')}
${lines.join('\n')}
echo UNCHANGED
`;
}

export async function prefixes(args,probe,service=false,binding){
 const expected=fixedBatches(service);
 const child=spawn('/usr/bin/ssh',[...args,'/bin/bash -c '+quote(prefixScript(probe,service))],
  {stdio:['pipe','pipe','ignore'],timeout:service?360000:240000});
 const done=once(child,'close');
 child.stdin.on('error',()=>{});
 const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 try{
  const initial=await next();
  const match=/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone [a-f0-9]{64} ([a-f0-9]{64}) [a-f0-9]{64}$/.exec(initial);
  assert.ok(match);
  const modules=await next();
  assert.match(modules,/^(asm|apm),ltm$/);
  if(binding&&!(modules===binding.modules&&initial==='PTY '+binding.snapshot))
   throw Error('Device state changed before validation');
  const input=await next();
  assert.ok(input?.length<=4096);
  const base=Buffer.from(input,'base64');
  assert.equal(sha(base),match[1]);
  assert.match(base.toString(),/^sys global-settings\s*\{\s*hostname [\w.-]+\s*\}\s*$/);
  preflight(base,'dual');
  const risk=service?modelServices(base,rows(service)):[preflight(base,autoDual),preflight(base,autoTls)];
  child.stdin.end('VALIDATE\n');
  const explicitTag=await next();
  assert.equal(explicitTag,'TAG_01070061');
  for(let i=1;i<=expected.length;i++){
   const reply=await next();
   if(reply!=='CLEAN '+i){
    if(/^FAILED [0-9]+ [A-Z0-9_]+$/.test(reply))console.error(reply);
    console.error('Fixed prefix validation unconfirmed at batch',i);
    throw Error('Inspect target');
   }
  }
  assert.equal(await next(),'UNCHANGED');
  assert.equal(await next(),undefined);
  assert.equal((await done)[0],0);
  if(service)return {result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules,risk,explicitTag,
   suite:sha(JSON.stringify(expected)),accepted:rows(service).map(({id,stage})=>id+'/'+stage),
   unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false};
  return {result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules,risk,explicitTag,
   suite:sha(JSON.stringify(expected)),forward:expected.length/2,combined:expected.length/2,
   unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false};
 }finally{
  child.stdin.destroy();
  if(child.exitCode===null&&child.signalCode===null)child.kill();
  await done;
 }
}
