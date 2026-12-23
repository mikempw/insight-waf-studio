import {test} from 'node:test';
import assert from 'node:assert/strict';
import {modelServices} from './rc63-services.mjs';
import {inverses} from './rc70-inverse.mjs';

test('strict Rust preflight exercises directly edited services and standalone inverse suffixes',()=>{
 assert.equal(modelServices('sys global-settings { hostname lab.example.invalid }\n',inverses()),'REVIEW');
});
