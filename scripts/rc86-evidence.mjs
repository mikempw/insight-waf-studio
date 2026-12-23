// Verify the original on-controller receipts before projecting aggregate results.
// Receipt consistency does not establish independent observer custody.
import assert from 'node:assert/strict';
import {readFileSync,realpathSync,lstatSync,readdirSync,writeFileSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {createHash} from 'node:crypto';
import {collect} from './rc82-evidence.mjs';
import {cases86,pin86} from '../test/rc86-cases.mjs';
import {parseCorpus} from '../test/ve-corpus.mjs';

// Keep both reference snapshots independent of the submitted receipt files.
// The drift diagnosis is evidence of a hold, never a replacement baseline.
function pinned(name,digest){
 const raw=readFileSync(new URL('../test/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(raw).digest('hex'),digest);
 return JSON.parse(raw);
}
const drift=pinned('rc73-live.json','0f1aaed9cb68237f3e72cd2c43fed27dc98e2bcb76fddf7f5cac5d8320918280');
const transaction=pinned('rc82-live.json','266ba045461579d8112ebedb7e7797e6ed36b0777c3a97f0cc17b2108c826a21');

export function project86(previous,observed,at){
 const rows=cases86();
 const expected=parseCorpus(rows.map(r=>r.sha256+' 0 ACCEPTED').concat('UNCHANGED').join('\n'),'rc86-asm');
 assert.deepEqual(observed,{before:drift,report:{...expected,rollbackVerified:false,deploymentEnabled:false},after:drift});
 // A fresh run changes its receipt time only. Check every suite, task,
 // input digest and non-authorizing flag, including the exact field set.
 const transactionReceiptAt=previous.recordedAt;
 const start=Date.parse(transactionReceiptAt);
 assert.ok(Number.isFinite(start)&&new Date(start).toISOString()===transactionReceiptAt);
 assert.ok(Number.isFinite(at)&&at>=start&&at-start<=3600000);
 assert.deepEqual(previous,{...transaction,recordedAt:transactionReceiptAt});
 return {...structuredClone(transaction),recordedAt:new Date(at).toISOString(),transactionReceiptAt,
  review:{suite:pin86,rows:expected.rows.map(({sha256,index,status,exit,codes})=>({sha256,index,status,exit,codes})),
   profile:'asm,ltm',mode:'verify-merge',accepted:rows.length,
   differentProvisioning:rows.filter(r=>r.module.startsWith('context86/')).length,
   unchanged:true,quarantines:drift.quarantines,historicalRecoveryVerified:false,reentryAuthorized:false}};
}

export function collect86(dirs,now=Date.now()){
 assert.equal(dirs.length,4);
 assert.equal(new Set(dirs).size,4);
 let last=now-3600000;
 for(const [index,dir] of dirs.entries()){
  const st=lstatSync(dir);
  assert.ok(isAbsolute(dir)&&realpathSync(dir)===dir&&st.isDirectory()&&st.uid===process.getuid()&&!(st.mode&0o077));
  const names=index===3?['results.json']:transaction.profiles.map(m=>(index?'editor-':'merge-')+m+'.json');
  assert.deepEqual(readdirSync(dir).sort(),names.toSorted());
  for(const name of names){
   const file=lstatSync(join(dir,name));
   assert.ok(file.isFile()&&file.nlink===1&&file.uid===process.getuid()&&!(file.mode&0o077));
   assert.ok(file.size>0&&file.size<(index===3?32768:16384));
   assert.ok(file.mtimeMs>=last&&file.mtimeMs<=now);
   last=file.mtimeMs;
  }
 }
 const {summary}=collect(dirs.slice(0,3),now);
 const path=join(dirs[3],'results.json');
 const raw=readFileSync(path,'utf8'),observed=JSON.parse(raw);
 assert.equal(JSON.stringify(observed),raw);
 return project86(summary,observed,last);
}
if(import.meta.main){
 const summary=collect86(process.argv.slice(2));
 const raw=JSON.stringify(summary,null,2)+'\n';
 writeFileSync(new URL('../test/rc86-live.json',import.meta.url),raw,{flag:'wx'});
 console.log(createHash('sha256').update(raw).digest('hex'));
}
