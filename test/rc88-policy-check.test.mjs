// All controller snapshots and public policies are synthetic. The CLI test
// supplies malformed inputs only, so it cannot open the original journal.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync,symlinkSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {installedSnapshot,verifyPolicy} from '../scripts/rc88-policy-check.mjs';

const key=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64');
const binding={inventory:'1'.repeat(64),journalDigest:'2'.repeat(64),
 pair:[['3'.repeat(64),'4'.repeat(64)],['5'.repeat(64),'6'.repeat(64)]]};
const policy={...binding,observer:key(),reviewer:key(),disposition:key(),broker:key(),coordinator:key()};
const raw=JSON.stringify(policy);
const hash=s=>createHash('sha256').update(s).digest('hex');
const pin=hash(raw);
const controller={binding,ids:[1,2,3],summary:{controllerHolds:0,quarantined:2,dispositions:0,watermark:100}};
async function run({args=['--staged',pin],input=raw,read=()=>structuredClone(controller),
 installed,clock=()=>200}={}){
 const staged=()=>({bytes:Buffer.from(input)});
 const result=await verifyPolicy(args,read,staged,installed,clock);
 assert.deepEqual(result,{status:'HOLD',reason:result.reason,authorityVerified:false,
  historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
 assert.match(result.reason,/^[A-Z_]+$/);
 return result.reason;
}

test('staged comparison uses canonical policy pin and exact historical pair without granting authority',async()=>{
 for(const input of [raw,raw+'\n'])assert.equal(await run({input}),'STAGED_PIN_AND_BINDINGS_MATCH');
 const denied=()=>assert.fail('malformed input reached controller');
 assert.equal(await run({args:['--staged',hash(raw+'\n')],input:raw+'\n',read:denied}),'POLICY_PIN_MISMATCH');
 assert.equal(await run({input:JSON.stringify({...policy,broker:key()}),read:denied}),'POLICY_PIN_MISMATCH');
 for(const input of [raw+'\n\n',raw+' ',raw.replace(policy.reviewer,policy.observer),'X'.repeat(4097)]){
  assert.equal(await run({input,read:denied}),'POLICY_UNCONFIRMED');
 }
 for(const args of [[],['--staged',pin,'extra'],['--installed',pin.toUpperCase()],['--file',pin]]){
  assert.equal(await run({args,read:denied}),'INVALID_ARGUMENTS');
 }
 for(const mismatch of [{inventory:binding.journalDigest},{journalDigest:binding.inventory},
  {pair:binding.pair.toReversed()}]){
  assert.equal(await run({read:()=>({...controller,binding:{...binding,...mismatch}})}),'BINDINGS_UNCONFIRMED');
 }
});

test('controller lock, drift, stale observations and clocks cannot yield a policy match',async()=>{
 for(const change of [{controllerHolds:1},{watermark:201},{quarantined:1},{dispositions:2}]){
  const read=()=>({...controller,summary:{...controller.summary,...change}});
  assert.equal(await run({read}),change.controllerHolds?'CONTROLLER_HELD':'ORIGINAL_PAIR_UNCONFIRMED');
 }
 let id=0;
 assert.equal(await run({read:()=>({...controller,ids:[++id]})}),'CHANGED_OR_STALE');
 for(const end of [199,10200,NaN]){
  const times=[200,end];
  assert.equal(await run({clock:()=>times.shift()}),'CHANGED_OR_STALE');
 }
});

test('installed confirmation compares both file identities and exact bytes',async()=>{
 const args=['--installed',pin],file={bytes:Buffer.from(raw),parent:[1n],child:[2n]};
 assert.equal(await run({args,input:'invalid',installed:()=>file}),'INSTALLED_PIN_AND_BINDINGS_MATCH');
 for(const delta of [{parent:[2n]},{child:[3n]},{bytes:Buffer.from(raw+'\n')}]){
  const reads=[file,{...file,...delta}];
  assert.equal(await run({args,installed:()=>reads.shift()}),'CHANGED_OR_STALE');
 }
 assert.equal(await run({args,installed:()=>{throw Error('private')}}),'POLICY_UNCONFIRMED');
});

const unprivileged={skip:process.platform!=='linux'||process.getuid()===0};
test('installed file checker refuses unprivileged directory and symlink',unprivileged,t=>{
 const directory=mkdtempSync(join(realpathSync(tmpdir()),'studio-check-'));
 t.after(()=>rmSync(directory,{recursive:true,force:true}));
 writeFileSync(join(directory,'disposition.json'),raw);
 symlinkSync(directory,join(directory,'redirect'));
 assert.throws(()=>installedSnapshot(directory));
 assert.throws(()=>installedSnapshot(join(directory,'redirect')));
});

test('invalid CLI input never prints contents, exceptions or controller paths',unprivileged,()=>{
 for(const input of ['secret marker','x'.repeat(4097)]){
  const result=spawnSync(process.execPath,[fileURLToPath(new URL('../scripts/rc88-policy-check.mjs',import.meta.url)),
   '--staged',pin],{input,encoding:'utf8',timeout:5000});
  assert.equal(result.status,2);
  assert.equal(JSON.parse(result.stdout).reason,'POLICY_UNCONFIRMED');
  assert.doesNotMatch(result.stdout+result.stderr,/secret marker|sqlite|private|[a-f0-9]{64}/);
 }
});
