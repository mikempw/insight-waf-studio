import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {validateStudioPolicy} from '../lib/rc91-studio-policy.mjs';

const linux={skip:process.platform!=='linux'};
const encode=value=>Buffer.from(JSON.stringify(value));
function rules(){
 return {schema:1,purpose:'studio-paired-management',uid:process.getuid(),gid:process.getgid(),
  enrollment:'a'.repeat(64),journalInode:'12345',drafts:'b'.repeat(64),pairSize:2,
  permissions:['local-check','attended-inspection','encrypted-preservation','independent-disposition'],
  deviceWrite:false,signing:false,release:false};
}

test('Studio policy binds the pair, controller and exact original draft material',linux,()=>{
 const expected=rules();
 for(const operation of ['local-check','baseline88','ltm91','reviews88','preserve88','archive88','disposition65']){
  validateStudioPolicy(encode(expected),expected,operation);
 }
 for(const patch of [{uid:expected.uid+1},{gid:expected.gid+1},{schema:2},{pairSize:1},
  {enrollment:'c'.repeat(64)},{journalInode:'12346'},{drafts:'d'.repeat(64)},
  {permissions:[]},{deviceWrite:true},{signing:true},{release:true},{extra:1}]){
  assert.throws(()=>validateStudioPolicy(encode({...expected,...patch}),expected,'baseline88'));
 }
 for(const bad of [null,Buffer.alloc(0),Buffer.concat([encode(expected),Buffer.from(' ')])]){
  assert.throws(()=>validateStudioPolicy(bad,expected,'baseline88'));
 }
});

test('no local trust policy can add signing, deployment or arbitrary MCP operations',linux,()=>{
 for(const operation of ['apply','inverse','ha','deployment','rehearsal','baseline88 ',null]){
  assert.throws(()=>validateStudioPolicy(encode(rules()),rules(),operation));
 }
 for(const patch of [{signing:true},{deviceWrite:true},{release:true},{pairSize:1},
  {permissions:rules().permissions.concat('apply')},{purpose:'disposition'},{journalInode:'0'}]){
  const r={...rules(),...patch};
  assert.throws(()=>validateStudioPolicy(encode(r),r,'local-check'));
 }
});

test('Studio CLI accepts no replacement policy, journal, target or force argument',linux,()=>{
 for(const args of [['check','--force'],['check','/other'],['release'],['install'],['prepare','other']]){
  const child=spawnSync(process.execPath,['scripts/rc91-studio-policy.mjs',...args],
   {encoding:'utf8',timeout:5000});
  assert.equal(child.status,2);
  assert.equal(child.stdout,'');
  assert.equal(child.stderr.trim(),'Studio pair policy refused');
 }
});
