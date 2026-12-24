// Run from repository root. The existing pinned worker and CLI remain unchanged.
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const wasm=readFileSync(join(process.env.CARGO_TARGET_DIR??'offline/validation/target',
 'wasm32-unknown-unknown/release/studio_validation.wasm'));
assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(wasm)),[]);
const source=readFileSync('offline/validation/web/worker.js','utf8').replaceAll('\r\n','\n');
assert.equal(source.split('WASM_PAYLOAD').length,2);
const worker=source.replace('WASM_PAYLOAD',wasm.toString('base64'));
const path='public/rc88-native-worker.js';
if(process.argv[2]==='--write')writeFileSync(path,worker);
else assert.ok(worker===readFileSync(path,'utf8').replaceAll('\r\n','\n'),'Rebuilt worker differs');
console.log(createHash('sha256').update(worker).digest('hex'));
