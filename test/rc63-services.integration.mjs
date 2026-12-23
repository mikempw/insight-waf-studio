import {test} from 'node:test';
import assert from 'node:assert/strict';
import {modelServices} from './rc63-services.mjs';

test('strict Rust preflight requires reversible service stages and empty cleanup diffs',()=>{
 assert.equal(modelServices('sys global-settings { hostname lab.example.invalid }\n'),'REVIEW');
});
