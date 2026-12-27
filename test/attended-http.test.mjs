import test from 'node:test';
import assert from 'node:assert/strict';
import {parseHttpSamples} from './attended-http.mjs';

test('all sixteen wizard probes must have a complete known response before the deadline',()=>{
 const good=Array(16).fill('A BODY 2499');
 const parse=x=>parseHttpSamples(x.join('\n'),()=>{});
 assert.equal(parse(good),'A'.repeat(16));
 for(const line of ['A BODY 2500','RESET CONNECT 8','TIMEOUT RESPONSE 2500','CONTENT BODY 8','A SEND 6'])
  assert.equal(parse([line,...good.slice(1)]),'?'+'A'.repeat(15));
 assert.equal(parse(['B BODY 9',...good.slice(1)]),'B'+'A'.repeat(15));
 for(const bad of [good.slice(1),[...good,good[0]],['unexpected',...good.slice(1)]])assert.throws(()=>parse(bad));
});
