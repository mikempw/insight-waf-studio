// A missed dispatch deadline invalidates an HA sample. Never relax those
// deadlines or retry failed trials to get a pass. Keep controller restart
// and real-time loopback checks away from competing compiles and replays.
import {accessSync,constants,readFileSync,readdirSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';

const root=fileURLToPath(new URL('../',import.meta.url));
// Git excludes the two native artifacts. Diagnose an incomplete build once
// before spawning hundreds of suites that use these exact engines.
if(process.platform==='linux'&&process.arch==='x64'){
 const missing=[];
 for(const [dir,pin] of [
  ['linux-x86_64','2cf2cd85772bd705adcbbe7843516baab97ca6d2dcccf3d0ade7beccf8448489'],
  ['rc88','873d0801429a2b4c67d701a2c04ffe11d37905d93b11af099f69d6b9842cf4d7']
 ]){
  const file='offline/bin/'+dir+'/bigip-offline';
  try{
   accessSync(root+file,constants.X_OK);
   if(createHash('sha256').update(readFileSync(root+file)).digest('hex')!==pin)missing.push(file);
  }catch{missing.push(file)}
 }
 if(missing.length){
  console.error('Missing or mismatched Rust test binaries. See README.md under Build and verification.');
  console.error(missing.join('\n'));
  process.exit(1);
 }
}
const files=readdirSync(new URL('../test/',import.meta.url))
 .filter(name=>name.endsWith('.test.mjs')).sort();
const isolated=['rc50-approval-flow.test.mjs','rc57-restart.test.mjs','rc77-ha-fresh.test.mjs'];
const others=files.filter(name=>!isolated.includes(name));
assert.deepEqual([...isolated,...others].sort(),files);
assert.ok(others.length>0);
for(const [group,jobs] of [[isolated,1],[others,5]]){
 console.log('Running '+group.length+' test files with concurrency '+jobs);
 const result=spawnSync(process.execPath,['--test','--test-concurrency='+jobs,
  ...group.map(file=>'test/'+file)],{cwd:root,stdio:'inherit'});
 if(result.error)throw result.error;
 if(result.status!==0)process.exit(result.status??1);
}
console.log('Completed all '+files.length+' test files');
