import {transactionEvidence} from './rc72-evidence.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {execFileSync,spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {receipt} from '../customer-git.mjs';
import {trustedLab} from '../trusted.mjs';
import {changeWizard,gitSettings} from '../public/change-wizard.mjs';

const sha=value=>createHash('sha256').update(value).digest('hex');

test('Git receipt binds a fresh tracking ref and includes only digest metadata',t=>{
 const cwd=mkdtempSync(join(tmpdir(),'rc39-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 const git=(...args)=>execFileSync('git',args,{cwd,encoding:'utf8'}).trim();
 const settings=url=>gitSettings('GitHub',url,'main','plans','One reviewer','Credential helper');
 for(const url of ['https://user:fixture@git.example/team/config','https://git.example/team/config?token=fixture'])
   assert.throws(()=>settings(url));
 const repository=settings('https://git.example/team/config');
 const raw=JSON.stringify({schema:'studio/change-plan-v2',rollbackRequired:true,repository,
   changes:[{privateKey:'fixture-key',deviceExport:'fixture-export',auth:{token:'fixture-token'}}]});
 git('init','-q','-b','main');
 git('config','user.name','QA');
 git('config','user.email','qa@example.invalid');
 git('config','commit.gpgSign','false');
 git('remote','add','origin',repository.url);
 const advance=()=>{
   git('commit','--allow-empty','-qm','fixture');
   git('update-ref','refs/remotes/origin/main','HEAD');
 };
 advance();
 const stale=receipt('inspect',raw,cwd).base;
 advance();
 assert.throws(()=>receipt('commit',raw,cwd,stale),/Base changed/);
 const base=git('rev-parse','HEAD');
 const {id}=receipt('commit',raw,cwd,base);
 assert.equal(git('rev-parse',id+'^'),base);
 assert.deepEqual(JSON.parse(git('show',id+':plans/receipt.json')),
   {schema:'studio/receipt-v1',digest:sha(raw),approval:'One reviewer',rollbackReference:base,deploymentEnabled:false});
 assert.doesNotMatch(git('show',id),/fixture-(key|export|token)/);
 git('remote','set-url','--push','origin','https://other.example/team/config');
 assert.throws(()=>receipt('inspect',raw,cwd),/Origin must match/);
});

test('MCP stdio requires initialization and exposes only scoped lab tools',async t=>{
 const child=spawn(process.execPath,[fileURLToPath(new URL('../lab-mcp.mjs',import.meta.url))],
  {env:{STUDIO_VERIFY_VE:'no'}});
 t.after(()=>child.kill());
 const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
 const result=[];
 for(const [id,method,params] of [
   [1,'tools/list'],[2,'initialize',{protocolVersion:'2025-11-25',clientInfo:{name:'test',version:'1'},capabilities:{}}],[3,'tools/list'],
   [undefined,'notifications/initialized'],[4,'tools/list'],[5,'tools/call',{name:'bigip_apply'}],
   [6,'tools/call',{name:'bigip_lab_inspect',arguments:{}}]
 ]){
  child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
  if(id)result.push(JSON.parse((await lines.next()).value));
 }
 child.stdin.end();
 assert.deepEqual(result.map(r=>r.id),[1,2,3,4,5,6]);
 assert.equal(result[0].error.code,-32002);
 assert.equal(result[2].error.code,-32002);
 assert.deepEqual(result[3].result.tools.map(x=>x.name),['bigip_lab_inspect','bigip_lab_validate_transaction']);
 assert.equal(result[4].error.code,-32602);
 assert.equal(result[5].result.isError,true);
});

const env={STUDIO_VERIFY_VE:'yes',VE_HOST:'192.0.2.11',BIND:'127.0.0.1',VE_USER:'qa',VE_PINS:'/test/pins',VE_KEY:'/test/key'};
const base='ltm node /Common/n { address 192.0.2.10 }';
const inspect={status:'REVIEW',sent:0,base,profile:{schema:'bigip-offline/lab-v1',ltm_level:'nominal',transport:'interactive',
  account_sha256:'a'.repeat(64),network_sha256:'b'.repeat(64),running_sha256:'c'.repeat(64),
  ha:'Standalone',permission_probe:'read-and-discard',target:'17.5.1.6',build:'0.0.25',ltm_sha256:sha(base)}};
const change='modify ltm node /Common/n connection-limit 11';

test('snapshot ownership and exact target and argument scope precede validation',async t=>{
 const calls=[];
 const lab=trustedLab(env,()=>true,async ([op])=>{calls.push(op);return inspect});
 t.after(()=>lab.discard('owner'));
 const {id}=await lab.action('inspect',{},'owner');
 const body={id,change,confirm:env.VE_HOST};
 await assert.rejects(lab.action('compare',body,'other'),/No current matching/);
 for(const extra of [{confirm:'192.0.2.12'},{apply:true},{change:'x'.repeat(32769)}])
   await assert.rejects(lab.action('compare',{...body,...extra},'owner'),/Confirm the displayed/);
 lab.discard('owner');
 await assert.rejects(lab.action('compare',body,'owner'),/No current matching/);
 assert.deepEqual(calls,['lab-probe']);
});

for(const fault of ['session revoked','baseline drift','changed device','rollback unverified']){
 test('single-use validation fails closed on '+fault,{skip:process.platform==='win32'&&'WSL /tmp required'},async()=>{
   let valid=true;
   const calls=[];
   const lab=trustedLab(env,()=>valid,async ([op])=>{
     calls.push(op);
     if(op==='lab-probe')return inspect;
     if(op==='transaction'){
       if(fault==='session revoked')valid=false;
       const tx=transactionEvidence(base,change,'modify ltm node /Common/n connection-limit 10');
       tx.rollback_gate.verified=fault!=='rollback unverified';
       return tx;
     }
     return {mode:'trusted-comparison',same_baseline_verified:fault!=='baseline drift',
       device:{unchanged:fault!=='changed device',status:'NATIVE_PASS'},native_verified:true,
       agreement:'BOTH_PASS',offline:{rollback_gate:{verified:true}}};
   });
   const {id}=await lab.action('inspect',{},'owner');
   const compare=()=>lab.action('compare',{id,change,confirm:env.VE_HOST},'owner');
   const beforeSend=fault==='session revoked'||fault==='rollback unverified';
   await assert.rejects(compare(),beforeSend?fault==='session revoked'?/Session or snapshot expired/:/Verification blocked/:/No verified post-check/);
   valid=true;
   await assert.rejects(compare(),/No current matching/);
   assert.deepEqual(calls,['lab-probe','transaction',...(beforeSend?[]:['compare-on-trusted-device'])]);
 });
}

test('wizard simulation sign-off does not carry over to fresh or missing evidence',t=>{
 const nodes=new Map();
 const el=(tag,textContent='')=>({tag,textContent,children:[],append(...xs){this.children.push(...xs)},
   replaceChildren(...xs){this.children=xs},get childElementCount(){return this.children.length},
   setAttribute(name,value){this[name]=value},removeAttribute(name){delete this[name]},focus(){},close(){this.open=false},showModal(){this.open=true}});
 const $=id=>{if(!nodes.has(id))nodes.set(id,el('div'));return nodes.get(id)};
 globalThis.window={addEventListener(){}};
 globalThis.Option=class {};
 t.after(()=>{delete globalThis.window;delete globalThis.Option});
 let evidence={tx:transactionEvidence(base,change,'modify ltm node /Common/n connection-limit 10')};
 changeWizard({$,el,work:{state:()=>({})},verifier:{evidence:()=>evidence}});
 const content=()=>$('flowContent').children;
 const button=name=>$('flowButtons').children.find(b=>b.textContent===name);
 const edit=(label,value)=>{
   const input=content().find(x=>x.textContent===label).children[0];
   input.value=value;
   input.oninput();
 };
 $('allModules').onclick();
 content().find(x=>x.className==='moduleGrid').children.find(x=>x.children[0].textContent.startsWith('LTM')).onclick();
 edit('Task','Node connection limit');
 const labels=content().filter(x=>x.tag==='label');
 edit(labels[1].textContent,'/Common/n');
 edit(labels[2].textContent,'11');
 for(const name of ['Add to change plan','Continue to dry run','Choose targets','Repository','Review plan','Review rollback','Approval','Approve simulation']){
   assert.ok(button(name),name);
   button(name).onclick();
   assert.equal($('flowError').textContent,'');
 }
 assert.equal($('flowHeading').textContent,'Simulation complete');
 assert.equal(button('Execute changes').disabled,true);
 const reopen=()=>{$('flowClose').onclick();$('configure').onclick()};
 evidence=structuredClone(evidence);
 reopen();
 assert.equal($('flowHeading').textContent,'Review this revision again');
 assert.equal(button('Execute changes').disabled,true);
 evidence=null;
 reopen();
 assert.match(content()[0].textContent,/Approval blocked/);
 assert.ok(button('Edit modules'));
 assert.equal(button('Execute changes'),undefined);
});
