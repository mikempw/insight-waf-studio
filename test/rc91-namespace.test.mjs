import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {checkNamespaceReceipt,namespaceScript,parseNamespace} from './rc91-protocol-trial.mjs';
import {aclVectors,aclControlVectors} from '../public/rc91-acl-vectors.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const raw=readFileSync(new URL('rc91-ve-namespace.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const receipt=JSON.parse(raw);
test('AFM namespace observation only runs the six reviewed probes and discards each transaction',()=>{
 assert.equal(isInspection('namespace91'),true);
 assert.deepEqual(JSON.parse(request88('namespace-rc91').trimEnd().split('\n').at(-1)).params,
  {name:'bigip_lab_namespace_rc91',arguments:{}});
 assert.throws(()=>namespaceScript('custom'));
 const script=namespaceScript();
 assert.equal(hash(script),'db8d0ecbf704bd023ba8d36f64bb07cc249089b71b9d7493563923f22250bb9f');
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.doesNotMatch(script,/commit cli|save sys|load sys|modify sys provision/);
 const vectors=[...aclVectors(),...aclControlVectors()];
 const rows=receipt.reports[0].rows.map(([id])=>vectors.find(r=>r.id===id));
 assert.equal(rows.length,6);
 assert.equal(hash(JSON.stringify(rows)),receipt.vectorDigest);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),rows.map(r=>
  'trial '+r.id+" '"+r.commands.join("' '")+"'"));
});
test('module availability, staging, syntax and MCPD evidence remain distinct on both profiles',()=>{
 assert.equal(hash(raw),'28a9594088328fc1ab59d3904bd71edbba96ef9d4ae4f8bfe97534cc02fefa0a');
 assert.equal(checkNamespaceReceipt(receipt),receipt);
 const snapshot='17.5.1.6 0.0.25 nominal Standalone '+['a','b','c'].map(x=>x.repeat(64)).join(' ');
 for(const [i,r] of receipt.reports.entries()){
  assert.deepEqual(r.namespaces,[['address-list',i?'UNEXPECTED':'OK'],['rule-list','UNEXPECTED'],['policy','UNEXPECTED']]);
  assert.equal(r.rows.filter(row=>row[1]==='ACCEPTED').length,i?0:1);
  for(const k of [3,4])assert.equal(r.rows[k][2],'3:PROVISION');
  const lines=['PTY '+snapshot,...r.namespaces.map(parts=>'NAMESPACE '+parts.join(' ')),
   ...r.rows.map(([id,result,detail])=>result==='ACCEPTED'?'DISCARDED '+id:'DETAIL '+id+' '+detail.replace(':',' ')),
   'UNCHANGED',''];
  const parse=a=>parseNamespace(a.join('\n'),snapshot);
  assert.deepEqual(parse(lines),r);
  for(let j=0;j<lines.length;j++)assert.throws(()=>parse(lines.filter((_,k)=>j!==k)));
  for(const altered of [lines.with(1,lines[2]),lines.with(-2,'CHANGED'),lines.with(2,'NAMESPACE rule-list secret'),
    lines.with(4,'DETAIL isolated-address 2 ERROR'),lines.with(4,'DETAIL isolated-address 1 OK')])assert.throws(()=>parse(altered));
 }
 for(const key of ['rollbackVerified','deploymentEnabled','reentryAuthorized','exclusiveWriterProven']){
  assert.equal(receipt[key],false);
  assert.throws(()=>checkNamespaceReceipt({...receipt,[key]:true}));
 }
});
