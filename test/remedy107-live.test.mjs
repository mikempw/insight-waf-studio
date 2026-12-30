// Historical, discarded checks only. A verify-merge result is not a command
// verdict, a retained object, a rollback or a deployment authorization.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {remedyCases,parseRemedy} from './remedy107.mjs';

const raw=readFileSync(new URL('../evidence/remedy-107-controls.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const record=JSON.parse(raw);
const hash=s=>createHash('sha256').update(s).digest('hex');
const cases=remedyCases();
// The first survey predates the second set of declaration probes.
const original={commands:cases.commands,declarations:cases.declarations.slice(0,12)};
const profiles=['asm,ltm','apm,ltm'];
const unexpected='STAGE_SYNTAX_UNEXPECTED',invalid='STAGE_SYNTAX_INVALID',failure='SUBMIT_FAILURE';
const merges={
 'rule-detached':'ACCEPTED','rule-missing':'REJECTED 01070341:3','rule-listener':'ACCEPTED',
 'template-merge':'REJECTED 01070734:3','ldap-merge':'REJECTED 01071176:3','ldap-bind-merge':'ACCEPTED',
 'link-alone':'REJECTED 01070178:3','link-pair':'ACCEPTED','lsn-merge':'ACCEPTED',
 'fps-merge':'ACCEPTED','pem-merge':'ACCEPTED','dns-merge':'INCONCLUSIVE'
};

test('the original 1.07 remedy pair binds only its 22 commands and 12 declaration inputs',()=>{
 assert.equal(hash(raw),'034269db63a8e09657b09e6fa91f8ddd63319a90bae28031079061c609c3b85f');
 assert.equal(record.source,'0764ffb7ec5fabf3b5043e650f434ff2988f336b');
 assert.equal(record.version,'1.07');
 assert.equal(record.managementRestored,true);
 assert.equal(record.baselineMatched,true);
 assert.equal(original.commands.length,22);
 assert.deepEqual(original.declarations.map(([id])=>id),Object.keys(merges));
 assert.equal(record.scope,hash(JSON.stringify(original)));
 assert.deepEqual(record.results.map(r=>r.modules),profiles);
});

for(const [slot,modules] of profiles.entries()){
 test(modules+' retains every command refusal, skipped inverse and separate merge result',()=>{
  const request=slot===1?invalid:unexpected;
  const expected=[
   failure,failure,failure,unexpected,failure,
   ...(slot===1?['REJECTED 01071175:3','REJECTED 01071176:3']:[unexpected,unexpected]),
   ...Array(5).fill(request),...Array(10).fill(unexpected)
  ];
  const checks=[
   ...original.commands.map(([id],i)=>({id,forward:expected[i],combined:'SKIPPED'})),
   ...original.declarations.map(([id])=>({id,merge:merges[id]}))
  ];
  assert.deepEqual(record.results[slot],{
   result:'OBSERVED',status:'DISCARDED',version:'17.5.1.6',build:'0.0.25',modules,
   validationOnly:true,productionApproved:false,cleanup:true,checks
  });
  for(const [i,row] of checks.entries()){
   const line=[row.id,row.forward??row.merge,row.combined??'MERGE_ONLY'].join('|');
   assert.deepEqual(parseRemedy(i,line),row);
  }
 });
}

test('paired merge corrections supply missing dependencies without changing the negative controls',()=>{
 const d=Object.fromEntries(original.declarations);
 assert.equal(d['rule-listener'],d['rule-detached']+d['rule-missing']);
 assert.equal(d['link-pair'],'gtm datacenter /Common/qa_dc { description qa }\n'+d['link-alone']);
 assert.equal(d['ldap-bind-merge'],d['ldap-merge'].replace(' }\n',' admin-encrypted-password @EPHEMERAL@ use-pool disabled }\n'));
 assert.doesNotMatch(raw,/admin-encrypted-password|@EPHEMERAL@/);
});
