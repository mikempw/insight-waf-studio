// A missed dispatch deadline invalidates an HA sample. Never relax those
// deadlines or retry failed trials to get a pass. Keep controller restart
// and real-time loopback checks away from competing compiles and replays.
import {readdirSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';

const root=fileURLToPath(new URL('../',import.meta.url));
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
