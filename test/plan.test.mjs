import test from 'node:test';
import assert from 'node:assert/strict';
import {contract,catalog,compileStep,provision,repository} from '../public/change-wizard.mjs';
test('catalog covers the 17.x provisioning families plus system, network, HA and unrecognized modules',()=>{
 const keys=new Set(catalog.map(c=>c[0]));
 for(const k of 'afm apm asm avr cgnat fps gtm ilx lc ltm pem swg urldb sslo vcmp sys net cm auth'.split(' '))assert(keys.has(k));
 const inv=provision('sys provision ltm { level nominal }\nsys provision additional { level minimum }\nsys provision apm { level none }');
 assert.equal(inv.get('ltm'),'nominal');assert.equal(inv.get('additional'),'minimum');assert.equal(inv.get('apm'),'none');
 for(const [module,,...tasks] of catalog)for(const task of tasks)if(!contract(module,task).modelTargets.length)assert.equal(compileStep({module,task}),null);
});
test('structured LTM operations require absolute safe paths',()=>{
 const entry={module:'ltm',task:'Virtual server pool',object:'/Common/shop',value:'/Common/green'};
 assert.equal(compileStep(entry),'modify ltm virtual /Common/shop pool /Common/green');
 for(const value of ['../x','/Common/../x','/Common/a; show','/Common/x\nfoo','/Common/'])assert.throws(()=>compileStep({...entry,value}));
 assert.equal(compileStep({...entry,module:'apm'}),null);
});
test('repository plans accept HTTPS project addresses and reject embedded credentials',()=>{
 const address='https://code.example.com/team/project.git';
 assert.equal(repository(address),address);
 for(const v of ['http://git.example/a/b','https://user:secret@git.example/a/b',address+'?token=bad',address+'#private','file:///path'])assert.throws(()=>repository(v));
});
