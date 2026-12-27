// Synthetic grants and temporary intent records only. No controller journal or guest.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {sha} from '../lib/rc88-saved-config.mjs';
import {explicitScope} from './attended-waf-explicit.mjs';
import {wafScope} from './attended-waf.mjs';
import {interrupted} from './attended-waf-recovery.mjs';

function fixture(){
 const binding={inventory:sha('lab'),pair:[[sha('ve1')],[sha('ve2')]]};
 const references=binding.pair.map(([target],i)=>({target,name:'F5BIGIP'+(i+1),
  modules:['asm,ltm','apm,ltm'][i],boot:sha('boot'+i),config:sha('config'+i),
  saved:sha('saved'+i),running:sha('running'+i),point:sha('point'+i)}));
 const prior={scope:'waf94',schema:1,issued:100,expires:200,disposableCopies:false,
  code:sha('prior'),service:'qa_guard/lifecycle/enabled-disabled-enabled',
  wizardFixture:explicitScope,deploymentEnabled:false,binding,references};
 return {...structuredClone(prior),issued:300,expires:400,code:sha('current'),
  cleanup:{prior,dirty:sha('residue')}};
}

const denied=/Residual profile recovery unconfirmed/;
function temporary(t){
 const root=realpathSync(mkdtempSync(join(tmpdir(),'studio-waf-interrupt-')));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 return root;
}

test('WAF cleanup rejects changed VE identity, prior scope, or absent residual evidence before reading an intent',t=>{
 const root=temporary(t);
 for(const key of ['name','target','modules','boot','config','point','running','saved']){
  const grant=fixture();
  grant.references[0][key]=grant.references[1][key];
  assert.throws(()=>interrupted(root,grant),denied,key);
 }
 for(const patch of [{scope:'wafcopy94'},{issued:300},{wizardFixture:wafScope},{cleanup:{}}]){
  const grant=fixture();
  Object.assign(grant.cleanup.prior,patch);
  assert.throws(()=>interrupted(root,grant),denied);
 }
 for(const dirty of [null,'',sha('running0'),sha('residue').toUpperCase()]){
  const grant=fixture();
  grant.cleanup.dirty=dirty;
  assert.throws(()=>interrupted(root,grant),denied);
 }
});

const posix={skip:!process.getuid&&'Protected intent files require POSIX ownership'};
const prefix=(root,prior)=>join(root,'trial-'+sha(JSON.stringify(prior))+'-guard-');
const value={step:'guard',fixture:wafScope,explicitScope,side:'1'};
const write=(path,record)=>writeFileSync(path,JSON.stringify(record),{mode:0o600});

test('only the exact unfinished first-VE guard intent qualifies for WAF cleanup',posix,t=>{
 const root=temporary(t),grant=fixture(),base=prefix(root,grant.cleanup.prior);
 const file=base+'intent.json';
 const check=()=>interrupted(root,grant);
 assert.throws(check,{code:'ENOENT'});
 write(file,{at:150,value});
 assert.equal(check(),grant.cleanup.dirty);
 const other=structuredClone(grant);
 other.cleanup.prior.code=sha('different revision');
 assert.throws(()=>interrupted(root,other),{code:'ENOENT'});
 for(const patch of [{side:'2'},{step:'clean-guard'},{fixture:explicitScope},
  {explicitScope:wafScope},{side:1},{unbound:true}]){
  write(file,{at:150,value:{...value,...patch}});
  assert.throws(check,denied);
 }
 write(file,{at:150,value});
 write(base+'result.json',{at:165,value:{cleanup:true}});
 assert.throws(check,denied);
});

test('the prior grant must cover the recorded intent under the same controller binding',posix,t=>{
 const root=temporary(t),grant=fixture(),file=prefix(root,grant.cleanup.prior)+'intent.json';
 const invalid=/Studio pair policy unavailable or changed/;
 for(const at of [99,200]){
  write(file,{at,value});
  assert.throws(()=>interrupted(root,grant),invalid);
 }
 write(file,{at:150,value});
 grant.binding.inventory=sha('another lab');
 assert.throws(()=>interrupted(root,grant),invalid);
 const overlap=fixture();
 overlap.issued=150;
 assert.throws(()=>interrupted(root,overlap),denied);
});
