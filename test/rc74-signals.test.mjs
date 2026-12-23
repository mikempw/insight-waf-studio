import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {gzipSync} from 'node:zlib';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {diagnoseUpdates} from '../lib/update-signals.mjs';
import {isInspection} from './rc57-authority.mjs';

test('only aggregate signals leave the filter, including rotated entries',t=>{
 const dir=mkdtempSync(join(tmpdir(),'signals-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const script=readFileSync(new URL('rc74-signals.sh',import.meta.url),'utf8')
  .replaceAll('\r','').replaceAll('/var/log/',dir+'/');
 const run=()=>{
  const r=spawnSync('bash',['-euo','pipefail','-c',script],{encoding:'utf8'});
  assert.equal(r.status,0);
  assert.equal(r.stderr,'');
  return r.stdout.trim();
 };
 assert.equal(run(),'SIGNALS 0 0 0 0 0');
 writeFileSync(dir+'/ltm','partial\nupdatecheck: Could not resolve secret.example\nother: timed out\nsoftware update: certificate verify failed\n');
 writeFileSync(dir+'/messages.1.gz',gzipSync('partial\nswupdate: connection refused\n'));
 assert.equal(run(),'SIGNALS 2 3 1 1 1');
});
test('observations require stable, bounded counts and preserve raw drift',()=>{
 const digest='a'.repeat(64),target={mac:'00:11:22:33:44:55',modules:'asm,ltm',running:digest};
 const sample=target.mac+' asm,ltm 17.5.1.6 0.0.25 nominal Standalone '+'b'.repeat(64)+' '+digest+' '+digest+'\n'+digest+' NONE\n';
 const run=(a,b=a)=>diagnoseUpdates(target,sample+a,'EMPTY '+target.mac,sample+b);
 const valid='SIGNALS 2 1 1 0 0';
 assert.equal(run(valid).historicalBaselineMatched,false);
 assert.equal(run(valid).updateLog.resolutionErrors,1);
 assert.throws(()=>run(valid,'SIGNALS 2 1 0 0 0'));
 for(const bad of ['SIGNALS 0 1 0 0 0','SIGNALS 20 0 0 0 0','SIGNALS 2 0 1 0 0',valid+' extra',''])assert.throws(()=>run(bad));
 assert.ok(isInspection('updates74')&&!isInspection('updates74-write'));
});
