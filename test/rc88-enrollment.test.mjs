import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {assemble} from '../scripts/rc88-enrollment.mjs';
import {checkPolicyFile} from '../lib/disposition-broker.mjs';

const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const pair=[['1'.repeat(64),'2'.repeat(64)],['3'.repeat(64),'4'.repeat(64)]];
const binding={inventory:'a'.repeat(64),journalDigest:'b'.repeat(64),pair};
const request={schema:1,purpose:'controller-enrollment',csrSha256:'c'.repeat(64),binding};
const roles=Object.fromEntries(['observer','reviewer','disposition','broker','coordinator'].map(role=>
 [role,generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64')]));
const records={csrSha256:request.csrSha256,binding:structuredClone(binding),roles};

test('assemble the pinned public policy without private keys or deployment authority',()=>{
 const bytes=assemble({request,records},hash(request),hash(records));
 assert.deepEqual(JSON.parse(bytes),{...binding,...roles});
 assert.equal(checkPolicyFile(bytes).authorityVerified,false);
 const r=spawnSync(process.execPath,['scripts/rc88-enrollment.mjs','assemble',hash(request),hash(records)],
  {input:JSON.stringify({request,records})});
 assert.equal(r.status,0);
 assert.deepEqual(r.stdout,bytes);
});

test('substitution of the independent record, CSR, pair, signer or controller blocks issuance',()=>{
 for(const mutate of [x=>x.records.binding.pair.reverse(),x=>x.request.binding.inventory='d'.repeat(64),
  x=>x.records.csrSha256='e'.repeat(64),x=>x.records.roles.reviewer=roles.broker,
  x=>x.records.roles.extra='unexpected',x=>x.records.roles.observer='invalid',
  x=>x.records.privateKey='unexpected',x=>x.request.release=true]){
  const input=structuredClone({request,records});
  mutate(input);
  assert.throws(()=>assemble(input,hash(input.request),hash(input.records)));
 }
 assert.throws(()=>assemble({request,records},hash(records),hash(request)));
});
