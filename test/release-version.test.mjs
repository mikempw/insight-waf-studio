import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {snapshot} from '../public/readiness.mjs';
import {offlineBundle} from '../scripts/rc88-offline-build.mjs';

const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const {version}=JSON.parse(read('package.json'));
const label=version.includes('-')?version.split('-').at(-1).toUpperCase():version.replace(/\.0$/,'');

test('Node, Compose and Helm identify the same Studio build',()=>{
 const lock=JSON.parse(read('package-lock.json'));
 assert.equal(lock.version,version);
 assert.equal(lock.packages[''].version,version);
 for(const [file,line] of [
  ['compose.yaml','    image: insight-waf-studio:'+version],
  ['charts/insight-waf-studio/Chart.yaml','version: '+version],
  ['charts/insight-waf-studio/Chart.yaml','appVersion: "'+version+'"'],
  ['charts/insight-waf-studio/values.yaml','  tag: "'+version+'"']
 ])assert.ok(read(file).split('\n').includes(line),file);
});

test('the recorded validation engine remains pinned independently of Studio',()=>{
 const pinned='version = "1.0.0-rc.88"';
 assert.ok(read('offline/validation/Cargo.toml').split('\n').includes(pinned));
 assert.ok(read('offline/validation/Cargo.lock').includes('name = "studio-validation"\n'+pinned));
});

test('current UI, handoff and standalone distribution match the candidate',()=>{
 assert.equal(snapshot.release,label);
 const html=read('public/index.html');
 assert.ok(html.includes('<title>Insight · BIG-IP Studio '+label+'</title>'));
 assert.ok(html.includes('BIG-IP STUDIO &nbsp; / &nbsp; '+label+'</small>'));
 const id=label.startsWith('RC.')?label.replace('.',''):label;
 for(const file of ['README.md','WORKFLOW.md','START-HERE.md']){
  assert.ok(read(file).includes('(HANDOFF-'+id+'.md)'),file);
 }
 assert.ok(read('HANDOFF-'+id+'.md').split('\n')[0].includes(label));
 const offline=read('STUDIO-OFFLINE.md');
 assert.ok(offline.includes('Studio-Offline-'+id+'.mjs'));
 const bundle=offlineBundle();
 assert.ok(bundle.split('\n')[0].includes(label));
 if(process.versions.node==='24.18.0'){
  assert.ok(offline.includes(createHash('sha256').update(bundle).digest('hex')),'Refresh the standalone digest');
 }
});
