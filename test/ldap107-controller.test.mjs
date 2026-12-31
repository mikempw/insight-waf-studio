// Local, synthetic records and fixture-only Python parsers. No endpoints.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {ldapRow,ldapTrialScope,ldapProgram,ldapAnchor} from '../lib/ldap107-qualification.mjs';
import {ldapFixture107} from './ldap107-live.mjs';
import {planActions} from '../public/plan-actions.mjs';
import {pairedLdap107,ldap107,ve107Form,ve107Proposal,ve107Command} from '../public/ve-scope107.mjs';
import {prepare} from '../public/change-wizard.mjs';
import {compileProposal,inverseLines} from '../lib/verified-plan.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {pairedState,pairedUndo,pairedShell} from '../lib/paired107.mjs';
import {planRequest} from '../lib/plan-mcp.mjs';

const {change,undo,preview:declaration}=ldap107;
const rows=compileProposal(change);
test('one fixed detached test object only',()=>{
 assert.equal(ldapTrialScope,ldapFixture107());
 assert.equal(hash(declaration),'d50764017784f09c106adb5a8fec63c99fb3f4712f266e7bae5cd3e516cfa89d');
 assert.equal(undo,'delete apm aaa ldap /Common/qa_ldap');
 assert.deepEqual(rows,[ldapRow]);
 assert.deepEqual(pairedUndo(rows),[undo]);
 assert.deepEqual(inverseLines(rows,undo),[undo]);
 assert.throws(()=>pairedShell(rows));
 for(const bad of [undo+'\n',undo.replace('qa_ldap','other')])assert.throws(()=>inverseLines(rows,bad));
 for(const bad of [change+' ',change+'\n'+change,declaration,undo,change.toUpperCase()])assert.throws(()=>planRequest('review',{change:bad}));
 for(const alter of [{command:declaration},{merge:declaration},{id:'waft'},{task:'WAF policy'},{extra:true}]){
  const other=[{...ldapRow,...alter}];
  assert.throws(()=>ldapProgram('deploy',{change},other));
  assert.throws(()=>pairedUndo(other));
 }
});
test('visibility requires the matching real pair, with no draft or arbitrary import',()=>{
 const form=ve107Form('apm','AAA server');
 assert.equal(form,pairedLdap107?ldap107:null);
 assert.equal(ve107Command(change),form);
 assert.equal(ve107Proposal(ldap107.rows),form);
 for(const bad of [{ve107:false},{object:'/Common/other'},{value:'blocking'},{extra:1}]){
  const edits=[{...ldap107.rows[0],...bad}];
  assert.equal(ve107Proposal(edits),null);
  assert.ok(prepare(edits).holds.length);
 }
 assert.equal(ve107Proposal([...ldap107.rows,...ldap107.rows]),null);
 if(!pairedLdap107){
  assert.ok(prepare(ldap107.rows).holds.length);
  assert.throws(()=>requireExtendedQualification(rows));
  for(const action of ['inspect','review','deploy'])assert.throws(()=>ldapProgram(action,{change},rows));
 }else assert.equal(requireExtendedQualification(rows),true);
});
test('restoration binds the exact post-image, unchanged peers and private journal identity',()=>{
 const snap=s=>'17.5.1.6 0.0.25 nominal Standalone '+[s,'ltm','net'].map(hash).join(' ');
 const original=snap('old'),changed=snap('new'),identity=hash('installed');
 const absent='STUDIO107 ldap apm,ltm ABSENT COMPLETE\n';
 const held='STUDIO107 ldap apm,ltm PRESENT '+identity+' COMPLETE\n';
 const plan={change,undo,original,changed,after:hash(held),baseline:hash(absent),format:2,
  ldapScope:ldapTrialScope,ldapIdentity:identity,untouched:hash('saved'),boot:hash('boot')};
 assert.ok(pairedState(rows,absent,false)&&pairedState(rows,held,true));
 assert.deepEqual(ldapAnchor(held),{ldapIdentity:identity});
 assert.throws(()=>ldapAnchor(held,'5'));
 assert.throws(()=>pairedState(rows,absent,true));
 assert.throws(()=>pairedState(rows,held,false));
 const program=ldapProgram('rollback',plan,rows);
 assert.ok(program.includes('identity='+identity));
 for(const bad of [{after:hash('wrong')},{ldapIdentity:hash('other')},{changed:changed.slice(0,-64)+hash('drift')},{baseline:hash('other')},
   {undo:'delete apm aaa ldap /Common/other'},{format:1},{ldapScope:hash('other')}]){
  assert.throws(()=>ldapProgram('rollback',{...plan,...bad},rows));
 }
});
test('raw selectors cannot initiate a review, historical rollback requires the full fixed inverse',async t=>{
 const original=globalThis.document;
 t.after(()=>{if(original===undefined)delete globalThis.document;else globalThis.document=original});
 const element=tag=>({tag,isConnected:true,children:[],setAttribute(){},
  append(child){this.children.push(child)},replaceChildren(){this.children=[]}});
 globalThis.document={createElement:element};
 for(const script of [undo,'delete apm aaa ldap /Common/other']){
  const parent=element('main'),calls=[];
  planActions(parent,async name=>{
   calls.push(name);
   return {status:'RETAINED',receipt:hash('receipt'),change,undo:script,management:'test',service:'test'};
  },change);
  const [panel]=parent.children;
  const buttons=()=>panel.children.filter(c=>c.tag==='button');
  assert.deepEqual(buttons().map(b=>b.textContent),['Check deployment status']);
  await buttons()[0].onclick();
  assert.deepEqual(calls,['deployment/status']);
  assert.equal(buttons().length,Number(script===undo));
  if(script===undo){
   assert.match(buttons()[0].textContent,/Roll back/);
   const text=panel.children.map(c=>c.textContent).join(' ');
   assert.ok(text.includes(ldap107.preview)&&text.includes(undo)&&!text.includes(change));
  }
 }
});

test('private spool and encrypted readback helper match the pinned paired trial bytes',()=>{
 for(const suffix of ['private.py','read.py']){
  const read=base=>readFileSync(new URL(base+'ldap107-'+suffix,import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(read('../lib/'),read('./'));
 }
 assert.doesNotMatch(declaration,/password|@EPHEMERAL@|studio-apm107-ldap|\$M\$/);
 assert.throws(()=>planRequest('review',{change,bind:'forbidden'}));
 assert.throws(()=>planRequest('deploy',{receipt:hash('receipt'),change}));
});
