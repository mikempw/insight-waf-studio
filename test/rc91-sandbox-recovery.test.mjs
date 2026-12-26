import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {savedScript91,savedResult91} from './rc88-readback.mjs';
import {sha} from '../lib/rc88-saved-config.mjs';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
const binding={host:'192.0.2.6',modules:'asm,ltm',snapshot:'17.5.1.6 0.0.25 nominal Standalone'+(' '+'a'.repeat(64)).repeat(3)};
const mac='02:00:00:00:00:01';
const script=savedScript91(binding,mac);
test('only fixed inspection with empty MCP arguments is available',()=>{
 assert.ok(isInspection('recovery91'));
 assert.ok(!isInspection('recovery91-write'));
 assert.deepEqual(JSON.parse(request88('recovery-rc91').trim().split('\n').at(-1)).params,
  {name:'bigip_lab_recovery_rc91',arguments:{}});
 assert.throws(()=>savedScript91(binding,mac+';id'));
 assert.throws(()=>savedScript91({...binding,modules:'ltm'},mac));
 assert.doesNotMatch(script,/\b(?:load|save|modify|create|delete|reboot)\s+(?:sys|ltm)/);
});
test('unknown, noisy, reordered and incomplete results cannot prove recovery',()=>{
 const expected=[sha('one'),sha('two')];
 const out=expected.join('\n')+'\nUNCHANGED\n';
 for(const bad of [out+'x',out.trim(),out.replace('UNCHANGED',''),'warning\n'+out])
  assert.throws(()=>savedResult91(bad,expected));
 assert.equal(savedResult91(out,expected.toReversed()).matched,false);
});
test('shell checks bound MAC, scope, files and snapshot on both sides and rejects drift',
 {skip:process.platform!=='linux'},t=>{
 const dir=mkdtempSync(tmpdir()+'/studio-recovery-');
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const expected=[sha('one'),sha('two')];
 const run=(address=mac)=>{
  writeFileSync(dir+'/bigip.conf','one');
  writeFileSync(dir+'/bigip_base.conf','two');
  const input=script.slice(script.indexOf('set -eo pipefail')).replace('/sys/class/net/eth0/address',dir+'/mac')
   .replace('in /config/bigip.conf /config/bigip_base.conf','in '+dir+'/bigip.conf '+dir+'/bigip_base.conf');
  writeFileSync(dir+'/mac',address);
  return spawnSync('/bin/bash',['-s'],{encoding:'utf8',input:`
   digest(){ sha256sum | awk '{print $1}'; }
   snapshot(){ echo '${binding.snapshot}'; }
   tmsh(){
    case "$*" in
    '-q list sys provision level') printf 'sys provision asm {\\n level nominal\\n}\\nsys provision ltm {\\n level nominal\\n}\\n';;
    *) exit 1;;
    esac
   }
   ${input}`});
 };
 const good=run();
 assert.equal(good.status,0);
 assert.ok(savedResult91(good.stdout,expected).matched);
 assert.notEqual(run(mac.replace(/1$/,'2')).status,0);
});

test('a stable unexplained difference remains visible only to passive recovery diagnostics',async()=>{
 const {diagnosticPair,stableDiagnostic}=await import('./rc91-recovery.mjs');
 const targets=['asm,ltm','apm,ltm'].map((modules,i)=>({mac:mac.slice(0,-1)+(i+1),modules,
  host:'192.0.2.'+(i+1),running:sha('history')}));
 const first=targets.map(t=>t.mac+' '+t.modules+' '+binding.snapshot+'\nUNCLASSIFIED NONE\nSIGNALS 1 0 0 0 0');
 const input={targets,first,last:first.slice(),runtime:targets.map(t=>'EMPTY '+t.mac),started:1,finished:2,challenge:'a'};
 const a=diagnosticPair(input),b=diagnosticPair({...input,challenge:'b',started:3,finished:4});
 assert.equal(a.state,null);
 assert.deepEqual(stableDiagnostic(a,b,5),{started:1,finished:4,historicalBaselineMatched:false,unresolvedDrift:true});
 assert.throws(()=>stableDiagnostic(a,a,5));
 assert.throws(()=>stableDiagnostic(a,b,10005));
 assert.throws(()=>stableDiagnostic(a,{...b,bindings:b.bindings.toReversed()},5));
 assert.throws(()=>diagnosticPair({...input,last:[first[0],first[1]+'extra']}));
 assert.throws(()=>diagnosticPair({...input,runtime:['NONEMPTY',input.runtime[1]]}));
});

test('disk and configuration readers use separate pipes and refuse a regular disk key file',
 {skip:process.platform!=='linux'},t=>{
 const root=mkdtempSync(tmpdir()+'/studio-private-fds-');
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const run=(mode)=>{
  const stub=`
  import {readBackupKey,readDiskKey} from './lib/rc88-saved-config.mjs';
  import assert from 'node:assert/strict';
  assert.equal(readBackupKey()[0],1);
  assert.equal(readDiskKey()[0],2);
  `;
  const key=n=>'node -e "process.stdout.write(Buffer.from(Array.from({length:32},(_,i)=>i+'+n+')))"';
  return spawnSync('/bin/bash',['-c',`node --input-type=module -e "${stub}" 3< <(${key(1)}) ${mode==='ok'?'4< <('+key(2)+')':'4< '+root+'/file'}`],
   {timeout:5000,encoding:'utf8'});
 };
 writeFileSync(root+'/file',Buffer.from(Array.from({length:32},(_,i)=>i+2)),{mode:0o600});
 assert.equal(run('ok').status,0);
 assert.notEqual(run('file').status,0);
});
