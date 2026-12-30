// Journal, package and readiness checks with no appliance or live grants.
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import {planJournal} from '../lib/plan-journal.mjs';
import {attachment107,attachmentUndo} from '../lib/attachment107-qualification.mjs';
import {pairedAttachment107} from '../public/ve-scope107.mjs';

test('a timestamp-changing attachment cannot invalidate an older raw rollback receipt',()=>{
 const db=new DatabaseSync(':memory:');
 try{
  const journal=planJournal(db);
  const parent={kind:'wizard-v1',format:2,target:'ve',actor:'user',boot:'boot',change:'studio-file107-rule',
   original:'before',changed:'ready',undo:'delete ltm rule /Common/qa_rule'};
  const plan={...parent,change:attachment107.command,undo:attachmentUndo,original:'ready',changed:'attached'};
  const id=journal.issue(parent);
  journal.move(id,'REVIEWED','DISPATCHING');
  journal.move(id,'DISPATCHING','RETAINED');
  assert.throws(()=>journal.issue(plan),/PENDING/);
  assert.equal(journal.current('ve').id,id);
  assert.equal(journal.read(id).stage,'RETAINED');
  assert.ok(journal.issue({...plan,target:'other'}));
 }finally{db.close()}
});

function child(script,setup=''){
 const url=new URL('../scripts/'+script+'.mjs',import.meta.url);
 const source=setup+'\nawait import('+JSON.stringify(url.href)+');';
 return spawnSync(process.execPath,['--input-type=module','-e',source],{
  cwd:new URL('../',import.meta.url),encoding:'utf8',timeout:30000,windowsHide:true,maxBuffer:4*1024*1024});
}
const absent=`
 import filesystem from 'node:fs';
 import * as modules from 'node:module';
 const rawRead=filesystem.readFileSync;
 filesystem.readFileSync=(file,...args)=>{
  if(file?.href?.endsWith('/evidence/attachment-107-live.json'))throw Error('Missing attachment receipt');
  return rawRead(file,...args);
 };
 modules.syncBuiltinESMExports();
 modules.registerHooks({load(url,ctx,next){
  const result=next(url,ctx);
  if(!url.endsWith('/public/ve-scope107.mjs'))return result;
  return {...result,source:String(result.source).replace('pairedAttachment107=false','pairedAttachment107=true')};
 }});
`;
test('a missing iRule attachment receipt holds only this admission and prevents packaging',()=>{
 const release=child('release-readiness',absent);
 assert.equal(release.status,1,release.stderr);
 const {studioTransactions:tx,status,productionReady,deploymentEnabled,blockers}=JSON.parse(release.stdout);
 assert.equal(status,'HOLD');
 assert.equal(productionReady,false);
 assert.equal(deploymentEnabled,false);
 assert.ok(blockers.some(b=>b.includes('fixed iRule attachment')));
 assert.equal(tx.fixed107.verified,true);
 assert.equal(tx.files107.verified,true);
 assert.equal(tx.attachment107.status,'HOLD');
 assert.equal(tx.attachment107.rowCount,0);
 const manifest=child('operator-files',absent);
 assert.notEqual(manifest.status,0);
 assert.equal(manifest.stdout,'');
 assert.match(manifest.stderr,/fixed attachment selection/);
});

test('operator ships the typed attachment helpers and only an admitted attachment transcript',()=>{
 const result=child('operator-files',`
  import filesystem from 'node:fs';
  import * as modules from 'node:module';
  const list=filesystem.readdirSync;
  filesystem.readdirSync=(dir,...args)=>dir==='runtime/postgres/native'?[]:list(dir,...args);
  modules.syncBuiltinESMExports();`);
 assert.equal(result.status,0,result.stderr);
 const files=result.stdout.split(/\r?\n/);
 for(const path of ['lib/attachment107-inventory.mjs','lib/attachment107-qualification.mjs'])
  assert.equal(files.filter(p=>p===path).length,1);
 assert.equal(files.filter(p=>p==='evidence/attachment-107-live.json').length,Number(pairedAttachment107));
});
