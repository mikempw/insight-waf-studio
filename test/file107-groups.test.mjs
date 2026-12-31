// Exercise the real release inputs. Negative cases run entirely inside
// disposable Node processes, with the file receipt unavailable.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {pairedFiles107,pairedGroups107} from '../scripts/paired-groups107.mjs';
import {file107Entries,pairedFileFamilies} from '../public/file-scope107.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {compileProposal} from '../lib/verified-plan.mjs';

const expected=file107Entries.filter(entry=>pairedFileFamilies.includes(entry.family));
const transcript='evidence/file-107-live.json';
const carrier=family=>['lsn','napt'].includes(family);
const hasCarrier=pairedFileFamilies.some(carrier);
const hasLink=pairedFileFamilies.includes('link');
const hasFps=pairedFileFamilies.includes('fps');
const hasRequest=pairedFileFamilies.includes('request');
test('only enabled file families with paired evidence count separately from the nine fixed selections',()=>{
 const files=pairedFiles107();
 assert.equal(files.status,expected.length?'VERIFIED':'DISABLED');
 assert.equal(files.verified,expected.length>0);
 assert.deepEqual(files.enabled,pairedFileFamilies);
 assert.deepEqual(files.profiles,[['asm','ltm'],['apm','ltm'],...(hasCarrier?[['cgnat','ltm']]:[]),...(hasFps?[['fps','ltm']]:[]),...(hasLink?[['gtm','ltm']]:[])]);
 assert.equal(files.level,'nominal');
 assert.deepEqual(files.groups,expected.map(({family,choices,merge,undo,scope})=>({
  family,tasks:choices.map(({module,task})=>({module,task})),merge,undo,scope,
  ...(family==='request'?{profiles:[['apm','ltm']]}:family==='link'?{profiles:[['gtm','ltm']]}:carrier(family)?{profiles:[['cgnat','ltm']]}:family==='fps'?{profiles:[['fps','ltm']]}:{})
 })));
 assert.equal(files.rowCount,expected.reduce((n,e)=>n+e.choices.length,0));
 assert.ok(!JSON.stringify(files).includes('studio-file107-'));
 for(const entry of file107Entries){
  const rows=compileProposal(entry.id);
  if(expected.includes(entry))assert.equal(requireExtendedQualification(rows),true);
  else assert.throws(()=>requireExtendedQualification(rows),/EXTENDED_UNQUALIFIED/);
 }
 assert.equal(pairedGroups107().rowCount,9);
 assert.equal(pairedGroups107().groups.length,7);
});

function child(script,setup=''){
 const url=new URL('../scripts/'+script+'.mjs',import.meta.url);
 return spawnSync(process.execPath,['--input-type=module','-e',setup+'\nawait import('+JSON.stringify(url.href)+');'],
  {cwd:new URL('../',import.meta.url),encoding:'utf8',timeout:30000,windowsHide:true,maxBuffer:4*1024*1024});
}

test('the operator manifest includes one paired file receipt only when required',()=>{
 // The optional downloaded database runtime is unrelated to manifest admission.
 const out=child('operator-files',String.raw`
  import fs from 'node:fs';
  import {syncBuiltinESMExports} from 'node:module';
  const list=fs.readdirSync;
  fs.readdirSync=(dir,...rest)=>dir==='runtime/postgres/native'?[]:list(dir,...rest);
  syncBuiltinESMExports();`);
 assert.equal(out.status,0,out.stderr);
 const manifest=out.stdout.trim().split(/\r?\n/);
 for(const path of ['public/file-scope107.mjs','lib/file107-qualification.mjs','lib/file107-guest.mjs','lib/cgnat107-inventory.mjs','lib/fps107-inventory.mjs','lib/link107-inventory.mjs','lib/link107-qualification.mjs'])
  assert.equal(manifest.filter(file=>file===path).length,1,path);
 assert.equal(manifest.filter(file=>file===transcript).length,expected.length?1:0);
 assert.equal(manifest.filter(file=>file==='evidence/link-107-live.json').length,hasLink?1:0);
 assert.equal(manifest.filter(file=>file==='evidence/request-107-live.json').length,hasRequest?1:0);
 for(const path of ['lib/request107-inventory.mjs','lib/request107-qualification.mjs'])
  assert.equal(manifest.filter(file=>file===path).length,1,path);
 assert.equal(manifest.filter(file=>file==='evidence/fps-107-live.json').length,hasFps?1:0);
});

const missing=String.raw`
 import fs from 'node:fs';
 import {registerHooks,syncBuiltinESMExports} from 'node:module';
 const read=fs.readFileSync;
 fs.readFileSync=(input,...args)=>{
  if(/\/evidence\/(file|carrier|cgnat|fps|link|request)-107-live\.json$/.test(input?.href)){
   process.stderr.write('missing file receipt\n');
   throw Error('Missing transcript');
  }
  return read(input,...args);
 };
 syncBuiltinESMExports();
 registerHooks({load(url,ctx,next){
  const result=next(url,ctx);
  if(!url.endsWith('/public/file-scope107.mjs'))return result;
  return {...result,source:String(result.source).replace(/export const pairedFileFamilies=Object\.freeze\(\[[^\]]*\]\);/,
   "export const pairedFileFamilies=Object.freeze(['rule','template']);")};
 }});`;

test('when file selections lack receipts, readiness holds while the seven command groups remain intact',()=>{
 const out=child('release-readiness',missing);
 assert.equal(out.status,1,out.stderr);
 const {studioTransactions:tx,status,productionReady,deploymentEnabled,blockers}=JSON.parse(out.stdout);
 assert.equal(status,'HOLD');
 assert.equal(productionReady,false);
 assert.equal(deploymentEnabled,false);
 assert.ok(blockers.some(text=>text.includes('enabled fixed file selections')));
 assert.equal(tx.fixed107.verified,true);
 assert.equal(tx.fixed107.rowCount,9);
 assert.deepEqual(tx.files107.enabled,['rule','template']);
 assert.equal(tx.files107.status,'HOLD');
 assert.equal(tx.files107.verified,false);
 assert.equal(tx.files107.rowCount,0);
 assert.deepEqual(tx.files107.groups,[]);
 assert.equal(out.stderr.match(/missing file receipt/g)?.length,2);
});

test('declaring CGNAT, FPS, a link or APM without a receipt holds readiness on the exact profile',()=>{
 for(const family of ['lsn','napt','fps','link','request']){
  const setup=missing.replace("['rule','template']",JSON.stringify([family]).replaceAll('"',"'"));
  const out=child('release-readiness',setup);
  assert.equal(out.status,1,out.stderr);
  const {studioTransactions:tx,status,deploymentEnabled,blockers}=JSON.parse(out.stdout);
  assert.equal(status,'HOLD');
  assert.equal(deploymentEnabled,false);
  assert.ok(blockers.some(text=>text.includes('enabled fixed file selections')));
  assert.equal(tx.fixed107.verified,true);
  assert.deepEqual(tx.files107.enabled,[family]);
  const extra=family==='request'?[]:[family==='link'?['gtm','ltm']:[family==='fps'?'fps':'cgnat','ltm']];
  assert.deepEqual(tx.files107.profiles,[['asm','ltm'],['apm','ltm'],...extra]);
  assert.equal(tx.files107.status,'HOLD');
  assert.equal(tx.files107.verified,false);
  assert.deepEqual(tx.files107.groups,[]);
 }
});

test('packaging fails before listing any files on missing receipts or inconsistent file profiles',()=>{
 const conflict=String.raw`
  registerHooks({load(url,ctx,next){
   const result=next(url,ctx);
   if(!url.endsWith('/public/ve-scope107.mjs'))return result;
   return {...result,source:String(result.source).replace("||nominal(['apm','ltm'])","")};
  }});`;
 for(const setup of [missing,missing+conflict]){
  const out=child('operator-files',setup);
  assert.equal(out.status,1,out.stderr);
  assert.match(out.stderr,/Check the fixed file selections/);
  assert.equal(out.stdout,'');
  // An invalid profile pair must be detected before evidence admission.
  assert.equal((out.stderr.match(/missing file receipt/g)??[]).length,setup===missing?2:0);
 }
});
