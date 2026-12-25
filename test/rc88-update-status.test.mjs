import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const program=readFileSync('test/rc88-update-status.sh','utf8').replaceAll('\r\n','\n');
const status=Array.from({length:5},(_,i)=>'sys software update-status Common/status'+i+' {\n    available none\n}\n').join('');
const settings='sys software update {\n    frequency weekly\n}\n';
const listing=settings+status;
const currentPin=sha(sha(listing)+'\n');
const substitute=program.replace('14197ccbc8c7694053ef96916f21655d9446fe9234e1ddc3198de2fdd5a99ec0',currentPin)
 .replace('2a3940ddb38cf5df54f6d8dbc80833857ab8b9cf033b56486017f8e0bb4a52df',sha(status));
test('only exact APM and ASM status telemetry may explain drift and the live fingerprint stays unfiltered',
 {skip:process.platform!=='linux'},()=>{
 const run=(text=listing,modules='apm,ltm',filter=substitute,after=text)=>{
  const raw='17.5.1.6 0.0.25 nominal Standalone '+sha(text)+' LTM NET';
  return spawnSync('bash',['-c',`set -euo pipefail
digest(){ sha256sum | awk '{print $1}'; }
tmsh(){ printf %s "$listing"; }
snapshot(){ printf %s "$after"; }
candidate=UNCLASSIFIED
${filter}
printf '%s' "$candidate"`],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',current:raw,levels:modules,listing:text,after:raw.replace(sha(text),sha(after))}});
 };
 const asm=settings.replace('    frequency','    check-status failure\n    errors 2\n    frequency');
 const filter=program.replace('762ab61f0e6dd8211f6741abe5b1962c4ae9012cd64dbfd4e5597f7dd184c88d',sha(sha(asm)+'\n'));
 assert.equal(run(asm,'asm,ltm',filter).stdout,sha(settings));
 assert.equal(run(asm,'apm,ltm',filter).stdout,'UNCLASSIFIED');
 for(const changed of [asm.replace('errors 2','errors 3'),asm.replace('weekly','daily'),asm+'sys ntp { }\n'])
  assert.equal(run(changed,'asm,ltm',filter).stdout,'UNCLASSIFIED');
 assert.equal(run(asm,'asm,ltm',filter,asm+'changed').status,96);
 const third=asm.replace('errors 2','errors 3');
 const thirdPin='e0d8d2ace0c3a11e63323a17e8b15e037081339579382899551dddfe03e6d49e';
 const pinned=filter.replace(thirdPin,sha(sha(third)+'\n'));
 assert.equal(run(third,'asm,ltm',pinned).stdout,sha(settings));
 assert.equal(run(third,'apm,ltm',pinned).stdout,'UNCLASSIFIED');
 assert.equal(run(third,'asm,ltm',pinned,asm).status,96);
 for(const changed of [third.replace('errors 3','errors 4'),third.replace('weekly','daily'),third+'sys ntp { }\n'])
  assert.equal(run(changed,'asm,ltm',pinned).stdout,'UNCLASSIFIED');
 for(const malformed of [asm,third.replace('failure','success'),third.replace('errors 3','errors 3\n    errors 3')])
  assert.equal(run(malformed,'asm,ltm',program.replace(thirdPin,sha(sha(malformed)+'\n'))).status,95);
 // A telemetry transition still invalidates the entire observation. The
 // new pin can explain only a fresh, stable pair of snapshots.
 const fourth=third.replace('errors 3','errors 4');
 const fourthPin='5e41a2fdf9d2c35bd2c4811a96ae704e3c12c508c92f16a5f01bcc3d9f3e3a26';
 const stable=pinned.replace(fourthPin,sha(sha(fourth)+'\n'));
 assert.equal(run(fourth,'asm,ltm',stable).stdout,sha(settings));
 assert.equal(run(fourth,'apm,ltm',stable).stdout,'UNCLASSIFIED');
 assert.equal(run(third,'asm,ltm',stable,fourth).status,96);
 assert.equal(run(fourth,'asm,ltm',stable,third).status,96);
 for(const changed of [fourth.replace('errors 4','errors 5'),fourth.replace('weekly','daily'),fourth+'sys ntp { }\n']){
  assert.equal(run(changed,'asm,ltm',stable).stdout,'UNCLASSIFIED');
 }
 for(const malformed of [third,fourth.replace('failure','success'),fourth.replace('errors 4','errors 4\n    errors 4')]){
  assert.equal(run(malformed,'asm,ltm',program.replace(fourthPin,sha(sha(malformed)+'\n'))).status,95);
 }
 assert.equal(run().stdout,sha(settings));
 assert.equal(run(listing,'apm,ltm',program).stdout,'UNCLASSIFIED');
 assert.equal(run(listing,'asm,ltm').stdout,'UNCLASSIFIED');
 for(const changed of [listing+'sys ntp { }\n',listing.replace('weekly','daily'),listing.replace('none','other'),listing+status])
  assert.equal(run(changed).stdout,'UNCLASSIFIED');
 assert.equal(run(listing,'apm,ltm',substitute,listing+'changed').status,94);
 assert.equal(run(listing,'apm,ltm',substitute.replace(sha(status),'0'.repeat(64))).status,92);
});

test('the three transaction groups only advertise the selected inspection tool',()=>{
 assert.equal(isInspection('tmsh88'),true);
 assert.throws(()=>request88('tmsh-rc88-3'));
 for(const i of [0,1,2]){
  const scope='tmsh-rc88-'+i;
  const lines=request88(scope).trim().split('\n');
  const list=spawnSync(process.execPath,['test/ve-protocol.mjs','root','192.0.2.1','/private/mock',scope+'@192.0.2.1'],
   {input:lines.slice(0,3).join('\n')+'\n',encoding:'utf8'});
  assert.equal(list.status,0);
  const [{name,inputSchema}]=JSON.parse(list.stdout.trim().split('\n').at(-1)).result.tools;
  assert.equal(name,'bigip_lab_tmsh_rc88_'+i);
  assert.equal(JSON.parse(lines[3]).params.name,name);
  assert.deepEqual(inputSchema,{type:'object',properties:{},additionalProperties:false});
 }
});
