import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {ingest} from '../public/import.mjs';
import {compile,defaults,fromJSON,proposal} from '../public/policy.mjs';

// Use minidom for the browser XML API subset in Node tests.
globalThis.DOMParser=class {
  parseFromString(text){
    const data=execFileSync('python3',['-c',String.raw`import json,sys,xml.dom.minidom as dom
doc=dom.parseString(sys.stdin.buffer.read())
nodes=list(doc.getElementsByTagName('*'))
print(json.dumps([dict(localName=n.localName,nodeName=n.nodeName,namespaceURI=n.namespaceURI,
 textContent="".join(c.data for c in n.childNodes if c.nodeType==3),attrs=dict(n.attributes.items()),childElementCount=sum(c.nodeType==1 for c in n.childNodes),
 parent=nodes.index(n.parentNode) if n.parentNode in nodes else None) for n in nodes]))`],{input:text,stdio:['pipe','pipe','ignore']});
    const nodes=JSON.parse(data);
    for(const n of nodes){
      n.getAttribute=k=>n.attrs[k]??null;
      n.parentElement=nodes[n.parent];
    }
    return {documentElement:nodes[0],getElementsByTagName:()=>nodes,querySelector:()=>null};
  }
};
test('builder import, deterministic export and validated scoped proposal',()=>{
  const d=defaults();d.paths=['/a','/b'];d.methods.push('PATCH');
  const doc=compile(d);
  assert.deepEqual(compile(fromJSON(doc)),doc);
  const snap={'/mgmt/tm/asm/policies/a-B':'f'.repeat(64)};
  assert.deepEqual(proposal(doc,snap).operations[0].body,{enforcementMode:'transparent'});
  assert.throws(()=>proposal(doc,{'/other':'f'.repeat(64)}));
  assert.throws(()=>compile({...d,paths:['/a?secret=1']}));
  assert.throws(()=>compile({...d,paths:['/../x']}));
  assert.throws(()=>compile({...d,methods:['POST']}));
  assert.throws(()=>fromJSON({policy:{...doc.policy,signatures:[]}}));
});
test('full JSON preserves large IDs, nested data, escaping, BOM, formatting and unrelated overrides',()=>{
  const raw='\uFEFF{\r\n "policy":{"name":"sample","enforcementMode":"transparent",'+
    '"signatures":[{"signatureId":200000011,"enabled":true}],"custom":{"text":"{\\"ok\\"}","id":900719925474099345},'+
    '"blocking-settings":{"violations":[{"name":"VIOL_URL","block":false}]}},"other": [true, null, -1.230e2]}\r\n';
  const p=ingest(raw);
  assert.equal(p.output(),raw);
  assert.equal(p.fields.length,4);
  p.fields[1].value='blocking';
  p.fields[2].value=false;
  p.fields[3].value=true;
  const out=p.output();
  assert.equal(out,raw.replace('transparent','blocking').replace('"enabled":true','"enabled":false').replace('"block":false','"block":true'));
  assert.equal(ingest(out).fields[1].value,'blocking');
});
test('XML namespace, compact flags, CRLF, comment, CDATA, escaped name and unrelated sections',()=>{
  const raw='<?xml version="1.0" encoding="UTF-8"?>\r\n<policy xmlns="http://www.f5.com/ASM/CP/policy" name="portal" other="&gt;">'+
   '<description>demo</description><blocking><enforcement_mode> transparent </enforcement_mode>'+
   '<violation id="REQUEST_TOO_LONG" name="large"><block>0</block><learn>true</learn></violation></blocking>'+
   '<!-- <block>0</block> --><extra><![CDATA[<x/>]]></extra><other name="a &amp; b"/></policy>';
  const p=ingest(raw);
  assert.equal(p.output(),raw);
  assert.equal(p.fields.length,5);
  p.fields[0].value='new-portal';
  p.fields[2].value='blocking';p.fields[3].value=true;
  const out=p.output();
  assert.equal(out,raw.replace('portal','new-portal').replace('transparent','blocking').replace('>0<','>1<'));
  assert.equal(ingest(out).fields[3].value,true);
  p.fields[1].value='Sales & services <portal>';
  assert.equal(ingest(p.output()).fields[1].value,p.fields[1].value);
});
test('XML prefixed tags and single quoted attributes',()=>{
  const x="<a:policy xmlns:a='urn:f5' name='x'><a:blocking><a:enforcement_mode>blocking</a:enforcement_mode></a:blocking></a:policy>";
  const p=ingest(x);p.fields[0].value='sample';
  assert.equal(p.output(),x.replace("'x'","'sample'"));
});
test('fail closed on unsafe or ambiguous files',()=>{
  for(const x of ['<!DOCTYPE policy><policy/>','<policy name="p">','{}\0','{"policy":{"name":"x","name":"y","enforcementMode":"blocking"}}','{"name":"bad","enforcementMode":"other"}','{"unrelated":true}'])
    assert.throws(()=>ingest(x));
});
