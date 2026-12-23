import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {diagnose,driftReport} from '../lib/drift-diagnosis.mjs';
import {compareBaseline} from './rc58-review.mjs';
import {isInspection} from './rc57-authority.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const baseline='sys software update {\n    auto-check enabled\n    frequency weekly\n}\n';
const target={mac:'00:11:22:33:44:55',modules:'asm,ltm',running:hash(baseline)};
const runtime='EMPTY '+target.mac;
const line=(raw,comparison)=>target.mac+' '+target.modules+' 17.5.1.6 0.0.25 nominal Standalone '+raw+' '+hash('ltm')+' '+hash('net')+'\n'+comparison+' NONE';
const current=line(hash('changed'),target.running);

test('an explanatory digest never substitutes for the raw baseline',()=>{
 const a=diagnose(target,current,runtime,current);
 assert.equal(a.historicalBaselineMatched,false);
 assert.equal(a.reason,'SOFTWARE_UPDATE_STATUS_ONLY');
 assert.throws(()=>compareBaseline(target,current.split('\n')[0],runtime,current.split('\n')[0]));
 const b=diagnose(target,line(target.running,target.running),runtime,line(target.running,target.running));
 assert.equal(b.reason,'RAW_MATCH');
 for(const profile of [a,b]){
  const r=driftReport([profile,{...b,modules:'apm,ltm'}]);
  assert.equal(r.status,'HOLD');
  assert.equal(r.reentryAuthorized,false);
  assert.equal(r.deploymentEnabled,false);
  assert.ok(!JSON.stringify(r).includes(target.running));
 }
 assert.throws(()=>driftReport([a,a]));
 assert.ok(isInspection('drift73')&&!isInspection('drift73-write'));
});

test('unstable, malformed and wrong-identity observations cannot certify a comparison',()=>{
 for(const changed of [current+'x',current.replace(target.modules,'apm,ltm'),current.replace('17.5','21.1'),
   current.replace(target.mac,'another'),current.replace('Standalone','Unknown')]){
  assert.throws(()=>diagnose(target,current,runtime,changed));
  assert.throws(()=>diagnose(target,changed,runtime,changed));
 }
 assert.throws(()=>diagnose(target,current,'BUSY',current));
});

test('the on-device filter preserves other drift and rejects ambiguous update records',
 {skip:process.platform!=='linux'},()=>{
 const program=readFileSync(new URL('rc73-drift.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
 const run=listing=>{
  const child=spawnSync('bash',['-c',`set -euo pipefail
tmsh(){ if [ "$2" = list ]; then echo "    name-servers none"; else cat; fi; }
digest(){ sha256sum | cut -d' ' -f1; }
current=stable
snapshot(){ echo stable; }
`+program.replace('/etc/resolv.conf','/dev/null')],{input:listing,encoding:'utf8',timeout:5000});
  assert.equal(child.status,0);
  assert.match(child.stdout,/ NONE\n$/);
  const report=line(hash(listing),child.stdout.trim().split(' ')[0]);
  return diagnose(target,report,runtime,report).reason;
 };
 const added='    check-status failure\n    errors 1\n';
 const changed=baseline.replace('    frequency',added+'    frequency');
 assert.equal(run(baseline),'RAW_MATCH');
 assert.equal(run(changed),'SOFTWARE_UPDATE_STATUS_ONLY');
 for(const text of [changed+baseline,changed+added,changed.replace('weekly','daily'),
  changed.replace('errors 1','errors 2'),changed.replace(added,added+added),
  changed.replace('    errors 1\n',''),changed+'ltm pool /Common/other { }\n']){
  assert.equal(run(text),'UNEXPLAINED_DRIFT');
 }
});
