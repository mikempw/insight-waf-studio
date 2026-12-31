// Assess release metadata and real archived observations only. No transport.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import test from 'node:test';
import {pairedWaftGroup107,pairedGroups107,pairedFiles107} from '../scripts/paired-groups107.mjs';
import {pairedWaft107,waft107,ve107Form} from '../public/ve-scope107.mjs';

test('one detached transparent policy is separate from the nine original selections and all merge files',()=>{
 const result=pairedWaftGroup107();
 assert.equal(pairedGroups107().rowCount,9);
 assert.ok(!pairedFiles107().enabled.includes('waft'));
 assert.equal(result.enabled,pairedWaft107);
 assert.equal(result.verified,pairedWaft107);
 assert.equal(result.status,pairedWaft107?'VERIFIED':'DISABLED');
 assert.equal(result.rowCount,Number(pairedWaft107));
 assert.equal(result.level,'nominal');
 assert.deepEqual(result.profiles,[['asm','ltm']]);
 assert.deepEqual(result.groups,pairedWaft107?[{family:'waft',tasks:[{module:'asm',task:'WAF policy'}],
  change:waft107.change,undo:waft107.undo,scope:ve107Form('asm','WAF policy').scope}]:[]);
});

test('lost or altered direct policy evidence holds only the affected group',()=>{
 const url=new URL('../scripts/paired-groups107.mjs',import.meta.url);
 const script=[
  "import fs from 'node:fs';",
  "import assert from 'node:assert/strict';",
  "import {registerHooks,syncBuiltinESMExports} from 'node:module';",
  "registerHooks({load(url,ctx,next){",
  " const result=next(url,ctx);",
  " if(!url.endsWith('/public/ve-scope107.mjs'))return result;",
  " return {...result,source:String(result.source).replace('pairedWaft107=false','pairedWaft107=true')};",
  "}});",
  "const read=fs.readFileSync;",
  "let path='',mutation='';",
  "fs.readFileSync=(file,...args)=>{",
  " const bytes=read(file,...args);",
  " if(!path||!file?.href?.endsWith(path))return bytes;",
  " if(!mutation)throw Error('Missing direct receipt');",
  " const record=JSON.parse(bytes);",
  " if(mutation==='closure')record.baselineMatched=false;",
  " else if(mutation==='identity')record.result.identityVerified=false;",
  " else if(mutation==='mode')record.result.enforcementMode='blocking';",
  " else if(mutation==='rollback')record.result.inverseOnly=false;",
  " else if(mutation==='profile')record.result.modules='apm,ltm';",
  " else if(mutation==='method')record.result.method='file-merge';",
  " else throw Error('UNKNOWN_TEST');",
  " return JSON.stringify(record,null,2)+'\\n';",
  "};",
  "syncBuiltinESMExports();",
  "const {pairedWaftGroup107,pairedGroups107}=await import("+JSON.stringify(url.href)+");",
  "assert.equal(pairedWaftGroup107().verified,true);",
  "for(const slot of [1,2])for(mutation of ['','closure','identity','mode','rollback','profile','method']){",
  " path='/evidence/waf-107-direct-'+slot+'.json';",
  " const group=pairedWaftGroup107();",
  " assert.equal(group.status,'HOLD');",
  " assert.equal(group.verified,false);",
  " assert.deepEqual(group.groups,[]);",
  " assert.equal(group.rowCount,0);",
  "}",
  "assert.equal(pairedGroups107().rowCount,9);"
 ].join('\n');
 const child=spawnSync(process.execPath,['--input-type=module','-e',script],{encoding:'utf8',windowsHide:true,timeout:30000});
 assert.ifError(child.error);
 assert.equal(child.status,0,child.stderr);
});
