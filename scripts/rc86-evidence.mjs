// Verify the original on-controller receipts before projecting aggregate results.
// Receipt consistency does not establish independent observer custody.
import assert from 'node:assert/strict';
import {readFileSync,realpathSync,lstatSync,readdirSync,writeFileSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {createHash} from 'node:crypto';
import {collect} from './rc82-evidence.mjs';
import {cases86,pin86} from '../test/rc86-cases.mjs';
import {parseCorpus} from '../test/ve-corpus.mjs';
import drift from '../test/rc73-live.json' with {type:'json'};

export function project86(previous,observed,at){
 const rows=cases86();
 const expected=parseCorpus(rows.map(r=>r.sha256+' 0 ACCEPTED').concat('UNCHANGED').join('\n'),'rc86-asm');
 assert.deepEqual(observed,{before:drift,report:{...expected,rollbackVerified:false,deploymentEnabled:false},after:drift});
 assert.equal(previous.version,expected.version);
 assert.equal(previous.build,expected.build);
 assert.deepEqual(previous.profiles,['asm,ltm','apm,ltm']);
 assert.equal(previous.batches,20);
 assert.equal(previous.negativeControls,4);
 assert.equal(previous.merge.length,29);
 assert.ok(previous.validationOnly&&previous.deploymentEnabled===false&&previous.rollbackVerified===false);
 assert.ok(at>=Date.parse(previous.recordedAt));
 return {...previous,recordedAt:new Date(at).toISOString(),transactionReceiptAt:previous.recordedAt,
  review:{suite:pin86,rows:observed.report.rows.map(({sha256,index,status,exit,codes})=>({sha256,index,status,exit,codes})),
   profile:'asm,ltm',mode:'verify-merge',accepted:rows.length,
   differentProvisioning:rows.filter(r=>r.module.startsWith('context86/')).length,
   unchanged:true,quarantines:drift.quarantines,historicalRecoveryVerified:false,reentryAuthorized:false}};
}

export function collect86(dirs,now=Date.now()){
 assert.equal(dirs.length,4);
 for(const dir of dirs){
  const st=lstatSync(dir);
  assert.ok(isAbsolute(dir)&&realpathSync(dir)===dir&&st.isDirectory()&&st.uid===process.getuid()&&!(st.mode&0o077));
 }
 const {summary}=collect(dirs.slice(0,3),now);
 assert.deepEqual(readdirSync(dirs[3]),['results.json']);
 const path=join(dirs[3],'results.json'),st=lstatSync(path);
 assert.ok(st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&!(st.mode&0o077)&&st.size>0&&st.size<32768);
 assert.ok(st.mtimeMs<=now&&st.mtimeMs>=now-3600000);
 const raw=readFileSync(path,'utf8'),observed=JSON.parse(raw);
 assert.equal(JSON.stringify(observed),raw);
 return project86(summary,observed,st.mtimeMs);
}
if(import.meta.main){
 const summary=collect86(process.argv.slice(2));
 const raw=JSON.stringify(summary,null,2)+'\n';
 writeFileSync(new URL('../test/rc86-live.json',import.meta.url),raw,{flag:'wx'});
 console.log(createHash('sha256').update(raw).digest('hex'));
}
