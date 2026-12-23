import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {chmodSync,linkSync,mkdirSync,renameSync,symlinkSync,unlinkSync,writeFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {setup} from './rc64-disposition-fixture.mjs';
import {openArchive} from '../lib/authority-archive.mjs';

const linux={skip:process.platform!=='linux'};
const encode=key=>key.export({format:'der',type:'spki'}).toString('base64');
const pin=()=>encode(generateKeyPairSync('ed25519').publicKey);
function fixture(t){
 const {path,archive:{trust,request,recordedAt}}=setup(t);
 const dir=join(dirname(path),'authority');
 mkdirSync(dir,{mode:0o700});
 const policy={inventory:'b'.repeat(64),journalDigest:trust.journalDigest,pair:trust.pair,
  observer:encode(trust.observer),reviewer:encode(trust.reviewer),
  disposition:encode(trust.disposition),broker:pin(),coordinator:pin()};
 t.mock.method(Date,'now',()=>751);
 return {dir,policy,receipt:{request,recordedAt,policy},file:join(dir,'retirement.json')};
}

test('archive retains exact RC59 bytes across restart and lease expiry',linux,t=>{
 const {dir,policy,receipt,file}=fixture(t);
 const first=openArchive(dir,policy),second=openArchive(dir,policy);
 assert.equal(first.exists(),false);
 assert.throws(()=>first.retrieve());
 assert.equal(first.store(receipt),createHash('sha256').update(JSON.stringify(receipt)).digest('hex'));
 assert.throws(()=>second.store({...receipt,recordedAt:751}));
 Date.now.mock.mockImplementation(()=>999999);
 assert.deepEqual(openArchive(dir,policy).retrieve(),receipt);
 assert.equal(second.exists(),true);
 assert.throws(()=>openArchive(dir,{...policy,broker:pin()}).retrieve());
 unlinkSync(file);
 assert.throws(()=>first.exists());
 assert.throws(()=>first.store(receipt));
});

test('invalid signatures, clocks and policy never consume the write slot',linux,t=>{
 const {dir,policy,receipt}=fixture(t);
 const archive=openArchive(dir,policy);
 const {request}=receipt;
 for(const invalid of [{recordedAt:699},{recordedAt:752},{extra:true},
  {policy:{...policy,inventory:'c'.repeat(64)}},{request:{...request,signature:'0'.repeat(128)}},
  {request:{...request,decidedAt:701}},{request:{...request,attestation:{
   ...request.attestation,fenceSignature:'0'.repeat(128)}}}]){
  assert.throws(()=>archive.store({...receipt,...invalid}));
 }
 Date.now.mock.mockImplementation(()=>1200);
 assert.throws(()=>archive.store(receipt));
 assert.equal(archive.exists(),false);
});

test('incomplete, redirected and corrupted archives fail closed',linux,t=>{
 const {dir,policy,receipt,file}=fixture(t);
 const archive=openArchive(dir,policy);
 writeFileSync(file,'truncated',{mode:0o400});
 assert.throws(()=>archive.exists());
 assert.throws(()=>archive.store(receipt));
 unlinkSync(file);
 symlinkSync('/dev/null',file);
 assert.throws(()=>archive.exists());
 assert.throws(()=>archive.store(receipt));
 unlinkSync(file);
 archive.store(receipt);
 linkSync(file,file+'.alias');
 assert.throws(()=>archive.retrieve());
 unlinkSync(file+'.alias');
 chmodSync(file,0o600);
 assert.throws(()=>archive.retrieve());
 writeFileSync(file,'corrupted');
 chmodSync(file,0o400);
 assert.throws(()=>openArchive(dir,policy).retrieve());
 chmodSync(dir,0o750);
 assert.throws(()=>openArchive(dir,policy));
 renameSync(dir,dir+'.retained');
 mkdirSync(dir,{mode:0o700});
 assert.throws(()=>archive.exists());
});
