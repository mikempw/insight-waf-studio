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
 assert.equal(script.match(/tmsh .*load .*$/gm)?.length,1);
 assert.match(script,/tmsh -q load sys config verify <\/dev\/null/);
});
test('unknown, noisy, reordered and incomplete results cannot prove recovery',()=>{
 const expected=[sha('one'),sha('two')];
 const out='EXIT_ZERO\n1 1 1 0\n'+expected.join('\n')+'\nUNCHANGED\n';
 for(const bad of [out+'x',out.trim(),out.replace('UNCHANGED',''),out.replace('EXIT_ZERO','OK')])
  assert.throws(()=>savedResult91(bad,expected));
 for(const counts of ['1 1 0 0','1 2 1 0','1 1 1 1','0 0 0 0'])
  assert.equal(savedResult91(out.replace('1 1 1 0',counts),expected).verify,'INCONCLUSIVE');
 assert.equal(savedResult91(out,expected.toReversed()).matchedAndAccepted,false);
 assert.equal(savedResult91(out.replace('EXIT_ZERO','VERIFY_FAILED'),expected).verify,'FAILED');
});
test('shell checks bound MAC, scope, files and snapshot on both sides and reduces private diagnostics',
 {skip:process.platform!=='linux'},t=>{
 const dir=mkdtempSync(tmpdir()+'/studio-recovery-');
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const expected=[sha('one'),sha('two')];
 const run=(action='',address=mac)=>{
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
    '-q load sys config verify') printf 'Validating configuration...\\n  /config/bigip.conf\\n  /config/bigip_base.conf\\n'; ${action||'true'};;
    *) exit 1;;
    esac
   }
   ${input}`});
 };
 const good=run();
 assert.equal(good.status,0);
 assert.ok(savedResult91(good.stdout,expected).matchedAndAccepted);
 const noisy=run('echo private-warning >&2');
 assert.ok(!noisy.stdout.includes('private'));
 assert.equal(savedResult91(noisy.stdout,expected).verify,'INCONCLUSIVE');
 assert.equal(savedResult91(run('return 1').stdout,expected).verify,'FAILED');
 assert.notEqual(run('',mac.replace(/1$/,'2')).status,0);
 assert.notEqual(run('echo changed >> '+dir+'/bigip.conf').status,0);
});
