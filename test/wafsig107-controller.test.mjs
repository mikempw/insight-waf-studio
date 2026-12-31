// Local, synthetic records and fixture-only Python parsers. No endpoints.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {hash} from '../lib/live-verify.mjs';
import {signatureRow,signatureScope107,signatureProgram,signatureAnchor} from '../lib/wafsig107-qualification.mjs';
import {wafSignatureFixture} from './waf107-signature-live.mjs';
import {planActions} from '../public/plan-actions.mjs';
import {pairedWafSignature107,wafSignature107,ve107Form,ve107Proposal,ve107Command} from '../public/ve-scope107.mjs';
import {prepare} from '../public/change-wizard.mjs';
import {pairedWafSignatureGroup107} from '../scripts/paired-groups107.mjs';
import {compileProposal,inverseLines} from '../lib/verified-plan.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {pairedState,pairedUndo,pairedShell} from '../lib/paired107.mjs';
import {planRequest} from '../lib/plan-mcp.mjs';

const {change,undo,preview:declaration}=wafSignature107;
const rows=compileProposal(change);
test('one immutable detached policy and signature override only',()=>{
 assert.equal(signatureScope107,wafSignatureFixture());
 assert.equal(hash(declaration),'e4d336eef243a5eed8b23736c1d746a11c6f67caec7e73dd99495c3a0221fb55');
 assert.equal(undo,'delete asm policy /Common/qa_guard');
 assert.deepEqual(rows,[signatureRow]);
 assert.deepEqual(pairedUndo(rows),[undo]);
 assert.deepEqual(inverseLines(rows,undo),[undo]);
 assert.throws(()=>pairedShell(rows));
 for(const bad of [undo+'\n',undo.replace('qa_guard','other')])assert.throws(()=>inverseLines(rows,bad));
 for(const bad of [change+' ',change+'\n'+change,declaration,undo,change.toUpperCase()])assert.throws(()=>planRequest('review',{change:bad}));
 for(const alter of [{command:declaration},{merge:declaration},{id:'waft'},{task:'WAF policy'},{extra:true}]){
  const other=[{...signatureRow,...alter}];
  assert.throws(()=>signatureProgram('deploy',{change},other));
  assert.throws(()=>pairedUndo(other));
 }
});
test('visibility requires the matching real pair, with no draft or arbitrary import',()=>{
 const form=ve107Form('asm','Signature settings');
 const status=pairedWafSignatureGroup107();
 assert.equal(status.status,pairedWafSignature107?'VERIFIED':'DISABLED');
 assert.equal(status.rowCount,Number(pairedWafSignature107));
 assert.equal(form,pairedWafSignature107?wafSignature107:null);
 assert.equal(ve107Command(change),form);
 assert.equal(ve107Proposal(wafSignature107.rows),form);
 for(const bad of [{ve107:false},{object:'/Common/other'},{value:'blocking'},{extra:1}]){
  const edits=[{...wafSignature107.rows[0],...bad}];
  assert.equal(ve107Proposal(edits),null);
  assert.ok(prepare(edits).holds.length);
 }
 assert.equal(ve107Proposal([...wafSignature107.rows,...wafSignature107.rows]),null);
 if(!pairedWafSignature107){
  assert.ok(prepare(wafSignature107.rows).holds.length);
  assert.throws(()=>requireExtendedQualification(rows));
  for(const action of ['inspect','review','deploy'])assert.throws(()=>signatureProgram(action,{change},rows));
 }else assert.equal(requireExtendedQualification(rows),true);
});
test('restoration binds the exact post-image, stable vendor and private journal identity',()=>{
 const snap=s=>'17.5.1.6 0.0.25 nominal Standalone '+[s,'ltm','net'].map(hash).join(' ');
 const original=snap('old'),changed=snap('new'),identity=hash('installed');
 const absent='STUDIO107 wafsig asm,ltm ABSENT 4 COMPLETE\n';
 const held='STUDIO107 wafsig asm,ltm IMPORTED 4 '+identity+' COMPLETE\n';
 const plan={change,undo,original,changed,after:hash(held),baseline:hash(absent),format:2,
  signatureScope:signatureScope107,signatureRevision:'4',signatureIdentity:identity,untouched:hash('saved'),boot:hash('boot')};
 assert.ok(pairedState(rows,absent,false)&&pairedState(rows,held,true));
 assert.deepEqual(signatureAnchor(held,'4'),{signatureIdentity:identity});
 assert.throws(()=>signatureAnchor(held,'5'));
 assert.throws(()=>pairedState(rows,absent,true));
 assert.throws(()=>pairedState(rows,held,false));
 const program=signatureProgram('rollback',plan,rows);
 assert.ok(program.includes('identity='+identity));
 for(const bad of [{after:hash('wrong')},{signatureIdentity:hash('other')},{signatureRevision:'5'},{baseline:hash('other')},
   {undo:'delete asm policy /Common/other'},{format:1},{signatureScope:hash('other')}]){
  assert.throws(()=>signatureProgram('rollback',{...plan,...bad},rows));
 }
});
test('raw selectors cannot initiate a review, historical rollback requires the full fixed inverse',async t=>{
 const original=globalThis.document;
 t.after(()=>{if(original===undefined)delete globalThis.document;else globalThis.document=original});
 const element=tag=>({tag,isConnected:true,children:[],setAttribute(){},
  append(child){this.children.push(child)},replaceChildren(){this.children=[]}});
 globalThis.document={createElement:element};
 for(const script of [undo,'delete asm policy /Common/other']){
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
   assert.ok(text.includes(wafSignature107.preview)&&text.includes(undo)&&!text.includes(change));
  }
 }
});

const script=['inventory','export'].map(name=>readFileSync(new URL('../lib/wafsig107-'+name+'.sh',import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
const py=process.platform==='win32'?'python':'python3';
function local(source,input,args=[]){
 const r=spawnSync(py,['-I','-S','-B','-c',source,...args],{input,encoding:'utf8',timeout:5000,windowsHide:true});
 assert.ifError(r.error);
 return r;
}
test('on-box help parser distinguishes load file from save json-file with ANSI text',()=>{
 const parser=script.split("python3 -I -S -B -c '")[1].split("' <<<")[0];
 assert.equal(local(parser,'\x1b[1mload\x1b[22m policy [name]\n file [filename]\x1b[0m').stdout.trim(),'SUPPORTED');
 assert.equal(local(parser,'load policy my_asm_policy overwrite file /tmp/my_asm_policy.plc').stdout.trim(),'SUPPORTED');
 for(const help of ['save policy [name] json-file [filename]','load policy [name] save policy [name] file [filename]','load policy [name] json-file [filename]'])
  assert.notEqual(local(parser,help).status,0);
});
test('read-only metadata join requires exactly the selected installed vendor and policy state',()=>{
 // Replace the only subprocess call before running the parser. No process,
 // credentials, endpoint or real inventory are available to the child.
 const parser=script.split("python3 -I -S -B -c '")[2].split("' \"$view\"")[0];
 const call='subprocess.check_output([helper,"-X","GET",path],timeout=12,stderr=subprocess.DEVNULL)';
 assert.equal(parser.split(call).length,2);
 const source=parser.replace('import hashlib,json,re,subprocess,sys','import hashlib,json,re,sys\nfixtures=json.load(sys.stdin)').replace(call,
  'json.dumps(fixtures[path.split("?")[0]]).encode("ascii")');
 assert.doesNotMatch(source,/subprocess|os\.system|socket/);
 const feed=(fault=()=>{})=>{
  const vendor={id:'sig',signatureId:200104718,isUserDefined:false,revision:'3'};
  const policy={id:'policy_1',partition:'Common',name:'qa_guard',enforcementMode:'blocking',virtualServers:[]};
  const rule={signatureReference:{link:'https://localhost/mgmt/tm/asm/signatures/sig'},inPolicy:true,enabled:true,
   performStaging:false,alarm:true,block:true};
  const page=o=>({totalItems:1,items:[o]});
  const data={'/tm/asm/signatures':page(vendor),'/tm/asm/policies':page(policy),'/tm/asm/policies/policy_1/signatures':page(rule)};
  fault(vendor,policy,rule,data);
  return JSON.stringify(data);
 };
 const after=['after','/usr/bin/restcurl'];
 const expected='POLICY 3 '+hash('policy_1|sig');
 assert.equal(local(source,feed(),['before',after[1]]).stdout.trim(),'VENDOR 3');
 assert.equal(local(source,feed(),after).stdout.trim(),expected);
 assert.equal(local(source,feed((v,p,r)=>delete r.inPolicy),after).stdout.trim(),expected);
 const page=d=>d['/tm/asm/policies/policy_1/signatures'];
 const sibling=(v,p,r,d)=>{const t=page(d);t.totalItems++;t.items.unshift({signatureReference:{link:'/mgmt/tm/asm/signatures/neighbor'}})};
 assert.equal(local(source,feed(sibling),after).stdout.trim(),expected);
 for(const alter of [
  (v,p,r,d)=>{sibling(v,p,r,d);page(d).items[0]=r},
  (v,p,r,d)=>{page(d).nextLink='https://example.invalid'},
  v=>v.isUserDefined=true,v=>delete v.revision,v=>v.signatureId=200000002,(v,p)=>p.id='other/target',
  (v,p)=>p.virtualServers=['listener'],(v,p)=>p.name='other',(v,p,r)=>r.performStaging=true,
  (v,p,r)=>r.inPolicy='false',(v,p,r)=>r.signatureId=200000002,(v,p,r)=>r.revision='2',
  (v,p,r)=>delete r.signatureReference,(v,p,r)=>r.signatureReference.link='https://example.invalid/sig',
  (v,p,r,d)=>d['/tm/asm/signatures'].totalItems=2,(v,p,r,d)=>d['/tm/asm/signatures'].nextLink='other'
 ])assert.notEqual(local(source,feed(alter),after).status,0,String(alter));
});
test('strict exported policy projection requires the explicit target, enabled state, mode and staging flags',()=>{
 const parser=script.split("<<'PY' 2>/dev/null\n")[1].split('\nPY\n')[0];
 const source=parser.slice(0,parser.indexOf('    limit = 16'))+
  '    root=json.loads(sys.stdin.read(),object_pairs_hook=unique)\n'+parser.slice(parser.indexOf('    # Reject escaped'));
 assert.doesNotMatch(source,/os\.open|os\.lstat/);
 const check=alter=>{
  const doc=JSON.parse(declaration);
  doc.policy.signatures[0].inPolicy='true';
  alter?.(doc.policy,doc.policy.signatures[0]);
  return local(source,JSON.stringify(doc),['unused','enabled']);
 };
 assert.match(check().stdout.trim(),/^CHECKED [a-f0-9]{64}$/);
 // REST independently proves policy membership even when the exporter omits it.
 assert.match(check((p,r)=>delete r.inPolicy).stdout.trim(),/^CHECKED [a-f0-9]{64}$/);
 assert.notEqual(check((p,r)=>delete r.inPolicy).stdout,check().stdout);
 assert.equal(check((p,r)=>r.enabled=false).stdout.trim(),'FIELDS T - YFFMM');
 for(const alter of [
  p=>p.enforcementMode='transparent',p=>p.partition='Tenant',p=>delete p.signatures,
  p=>p['signature-settings'].signatureStaging=false,
  (p,r)=>r.enabled=false,(p,r)=>r.performStaging=true,(p,r)=>r.inPolicy=false,
  (p,r)=>r.signatureId=200000002,(p,r)=>p.signatures.push(r),(p,r)=>r.$ref='other'
 ])assert.notEqual(check(alter).status,0,String(alter));
});
