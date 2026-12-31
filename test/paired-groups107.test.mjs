// Exercise the build checks against repository evidence only. Missing inputs
// and modified UI source are simulated inside the test process or a child.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {spawnSync} from 'node:child_process';
import {pairedGroups107} from '../scripts/paired-groups107.mjs';
import {paired106} from '../scripts/qualification-106.mjs';

const names=['cache','resolver','app','dos','linked','filter','bot'];
test('seven fixed proposals cover nine selections and retain the distinct inverse sequences',()=>{
 const check=pairedGroups107();
 assert.equal(check.verified,true);
 assert.deepEqual(check.active,['apm','asm','ltm']);
 assert.equal(check.level,'nominal');
 assert.deepEqual(check.groups.map(g=>g.family),names);
 assert.equal(check.rowCount,9);
 assert.equal(new Set(check.groups.flatMap(g=>g.tasks.map(t=>t.module+'/'+t.task))).size,9);
 assert.equal(new Set(check.groups.map(g=>g.change)).size,7);
 const [, , app,dos,linked]=check.groups;
 assert.deepEqual(dos.tasks,[{module:'afm',task:'DoS profile'},{module:'security',task:'DoS protection'}]);
 assert.equal(dos.change.split('\n').length,1);
 assert.equal(app.undo,'delete sys application service /Common/qa_app.app/qa_app');
 assert.deepEqual(linked.tasks,[{module:'apm',task:'Access policy'},{module:'apm',task:'Access profile'}]);
 assert.equal(linked.undo,'delete apm profile access /Common/qa_ap\ndelete apm policy access-policy /Common/qa_access');
 assert.match(check.limitation,/disposable VE copies only/);
});

test('a missing or altered paired transcript removes the affected groups without changing 1.06',()=>{
 const read=fs.readFileSync;
 try{
  for(const [file,excluded,rows] of [
   ['cache',['cache','resolver'],7],['detached',['app','dos','linked'],4],['protection',['filter','bot'],7]
  ])for(const missing of [true,false]){
   fs.readFileSync=(url,...args)=>{
    if(url?.href?.endsWith('/evidence/'+file+'-107-live.json')){
     if(missing)throw Error('No transcript');
     return read(url,...args)+' ';
    }
    return read(url,...args);
   };
   syncBuiltinESMExports();
   const checked=pairedGroups107();
   assert.equal(checked.verified,false);
   assert.equal(checked.rowCount,rows);
   assert.deepEqual(checked.groups.map(g=>g.family),names.filter(n=>!excluded.includes(n)));
   assert.equal(paired106(),true);
  }
 }finally{fs.readFileSync=read;syncBuiltinESMExports()}
 assert.equal(pairedGroups107().verified,true);
});

function child(script,setup){
 const url=new URL('../scripts/'+script+'.mjs',import.meta.url);
 return spawnSync(process.execPath,['--input-type=module','-e',setup+'\nawait import('+JSON.stringify(url.href)+');'],
  {cwd:new URL('../',import.meta.url),encoding:'utf8',timeout:30000});
}

const missingCache=String.raw`
 import fs from 'node:fs';
 import {syncBuiltinESMExports} from 'node:module';
 const read=fs.readFileSync;
 fs.readFileSync=(input,...rest)=>{
  if(input?.href?.endsWith('/evidence/cache-107-live.json'))throw Error('Missing cache transcript');
  return read(input,...rest);
 };
 syncBuiltinESMExports();`;

test('readiness holds when a 1.07 source is unavailable and reports only the remaining groups',()=>{
 const out=child('release-readiness',missingCache);
 assert.equal(out.status,1,out.stderr);
 const {studioTransactions:tx,status,productionReady,deploymentEnabled,blockers}=JSON.parse(out.stdout);
 assert.equal(status,'HOLD');
 assert.equal(productionReady,false);
 assert.equal(deploymentEnabled,false);
 assert.ok(blockers.some(text=>text.includes('seven exact VE proposals')));
 assert.equal(tx.extendedTrialsVerified,true);
 assert.equal(tx.pairedTrialsVerified,true);
 assert.equal(tx.singleOperationOnly.length,18);
 assert.equal(tx.fixed107.verified,false);
 assert.deepEqual(tx.fixed107.groups.map(g=>g.family),names.slice(2));
});

test('the operator manifest rejects missing evidence and an incorrect browser inverse before listing files',()=>{
 const wrongUndo=String.raw`
  import {registerHooks} from 'node:module';
  registerHooks({load(url,context,next){
   const m=next(url,context);
   if(!url.endsWith('/public/ve-scope107.mjs'))return m;
   const source=String(m.source).replace('delete sys application service /Common/qa_app.app/qa_app',
    'delete sys application service /Common/qa_app');
   return {...m,source};
  }});`;
 for(const setup of [missingCache,wrongUndo]){
  const out=child('operator-files',setup);
  assert.equal(out.status,1,out.stderr);
  assert.match(out.stderr,/Check the seven fixed VE proposals/);
  assert.equal(out.stdout,'');
 }
});
