import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import metadata from '../package.json' with {type:'json'};

const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8');
test('Node, lockfile, Helm and Compose identify the same Studio candidate',()=>{
 const {version}=metadata;
 const lock=JSON.parse(read('package-lock.json'));
 assert.equal(lock.version,version);
 assert.equal(lock.packages[''].version,version);
 assert.deepEqual(lock.packages[''].dependencies,metadata.dependencies);
 const chart=read('charts/insight-waf-studio/Chart.yaml');
 assert.equal(chart.match(/^version: (\S+)/m)[1],version);
 assert.equal(chart.match(/^appVersion: "([^"]+)"/m)[1],version);
 assert.equal(read('charts/insight-waf-studio/values.yaml').match(/^  tag: "([^"]+)"/m)[1],version);
 assert.equal(read('compose.yaml').match(/image: insight-waf-studio:(\S+)/)[1],version);
});
test('both build stages are pinned and dependencies are locked',()=>{
 const docker=read('Dockerfile');
 const images=docker.split(/\r?\n/).filter(line=>line.startsWith('FROM '));
 assert.equal(images.length,2);
 for(const image of images)assert.match(image,/@sha256:[a-f0-9]{64}(?: |$)/);
 assert.match(docker,/cargo build --locked/);
 assert.match(docker,/npm ci --omit=dev --ignore-scripts/);
});
