// Linux / WSL lab checks. These are origin tests, not native appliance results.
import test from 'node:test';
import assert from 'node:assert/strict';
import {withOrigins} from './rc29-origins.mjs';

test('two independent backends, TLS identity and backend health transitions',{timeout:30000},async()=>{
 await withOrigins(async origins=>{
   const [blue,green]=origins;
   for(const origin of origins){
     const plain=await origin.probe({encrypted:false,path:'/identity'});
     assert.equal(plain.status,200);
     assert.equal(plain.tls,null);
     for(const version of ['TLSv1.2','TLSv1.3']){
       const secure=await origin.probe({version,path:'/identity'});
       assert.equal(secure.tls,version);
       assert.equal(secure.status,200);
       assert.equal(secure.id,plain.id);
     }
     await assert.rejects(origin.probe({servername:'wrong.example.invalid'}),{code:'ERR_TLS_CERT_ALTNAME_INVALID'});
   }
   await assert.rejects(blue.probe({ca:green.cert}),{code:'DEPTH_ZERO_SELF_SIGNED_CERT'});
   for(const state of [[true,true],[false,true],[false,false],[true,false],[true,true]]){
     origins.forEach((o,i)=>o.setHealthy(state[i]));
     for(const encrypted of [false,true]){
       const responses=await Promise.all(origins.map(o=>o.probe({encrypted})));
       assert.deepEqual(responses.map(r=>r.id),['blue','green']);
       assert.deepEqual(responses.map(r=>r.status),state.map(up=>up?200:503));
       assert.deepEqual(responses.map(r=>r.healthy),state);
     }
   }
 });
});
