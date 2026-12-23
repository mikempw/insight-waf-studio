import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {checkPolicyFile,compareCandidate} from '../lib/disposition-broker.mjs';

const pin=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64');
const policy={inventory:'1'.repeat(64),journalDigest:'2'.repeat(64),
 pair:[['a'.repeat(64),'3'.repeat(64)],['b'.repeat(64),'4'.repeat(64)]],
 observer:pin(),reviewer:pin(),disposition:pin(),broker:pin(),coordinator:pin()};
const raw=JSON.stringify(policy);
function run(input){
 const r=spawnSync(process.execPath,[fileURLToPath(new URL('../scripts/check-disposition-format.mjs',import.meta.url))],
  {input,encoding:'utf8',timeout:5000});
 assert.equal(r.stderr,'');
 return [r.status,JSON.parse(r.stdout)];
}
test('offline public policy digest matches compact installed representation without granting authority',()=>{
 const expected={status:'FORMAT_ONLY',sha256:createHash('sha256').update(raw).digest('hex'),
  authorityVerified:false,deploymentEnabled:false};
 assert.deepEqual(run(raw),[0,expected]);
 assert.deepEqual(checkPolicyFile(Buffer.from(raw+'\n')),expected);
});
test('reject reordered or duplicate fields, repeated roles, malformed pins, and oversized input without echo',()=>{
 for(const value of [raw+'\n\n',raw+' ',raw.replace('{','{"inventory":"other",'),
  JSON.stringify({broker:policy.broker,...policy}),raw.replace(policy.observer,policy.broker),
  raw.replace(policy.observer,'x'.repeat(60)),JSON.stringify({...policy,pair:policy.pair.toReversed()})]){
  assert.throws(()=>checkPolicyFile(Buffer.from(value)));
 }
 for(const input of ['x'.repeat(4097),'{"sensitive":"no echo"}']){
  assert.deepEqual(run(input),[2,{status:'INVALID_FORMAT',authorityVerified:false,deploymentEnabled:false}]);
 }
});

test('candidate comparison binds both incidents and cannot grant authority',()=>{
 const {inventory,journalDigest,pair}=policy;
 const bytes=Buffer.from(raw);
 assert.deepEqual(compareCandidate(bytes,{inventory,journalDigest,pair}),{
  status:'BINDINGS_MATCH_ONLY',sha256:createHash('sha256').update(raw).digest('hex'),
  authorityVerified:false,deploymentEnabled:false});
 for(const mismatch of [{inventory:journalDigest},{journalDigest:inventory},{pair:pair.toReversed()},
  {pair:[pair[0],pair[0]]},{pair:[pair[0],[pair[1][0],'5'.repeat(64)]]}]){
  assert.throws(()=>compareCandidate(bytes,{inventory,journalDigest,pair,...mismatch}));
 }
 assert.throws(()=>compareCandidate(Buffer.from(raw.replace(policy.observer,policy.broker)),policy));
});
