// Compare the listener choices independently through the declarative parser.
// New service names and addresses, no physical network, no implicit deletes.
import {affinityVectors} from '../public/rc91-affinity-vectors.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function affinityCases(){
 assert.equal(arguments.length,0);
 const cases=affinityVectors().filter(row=>!row.id.endsWith('-combined')).map(({id,commands},index)=>{
  const fields=commands[7].split(' ip-protocol ')[1].split(' source-address-translation ')[0]
   .replace('profiles add {','profiles {').replace('persist replace-all-with {','persist {')
   .replace('/Common/qa_origin','/Common/aff91_pool').replace('/Common/qa_missing','/Common/aff91_missing');
  const text=[
   'ltm node /Common/aff91_a { address 192.0.2.81 }',
   'ltm node /Common/aff91_b { address 192.0.2.82 }',
   'ltm pool /Common/aff91_pool { members { /Common/aff91_a:8080 { address 192.0.2.81 } /Common/aff91_b:8080 { address 192.0.2.82 } } monitor /Common/http }',
   'ltm virtual /Common/aff91_vip { destination /Common/198.51.100.11:80 ip-protocol '+fields+' }'
  ].join('\n')+'\n';
  assert.ok(text.length<1400&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:node|pool|virtual) \/Common\/aff91_[a-z]+ \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'affinity/'+id,text,sha256:sha(text)});
 });
 assert.equal(cases.length,38);
 assert.equal(new Set(cases.map(c=>c.text)).size,38);
 assert.equal(sha(JSON.stringify(cases)),'a05b03dedc69193ff17f6ec60b460cf425a371c9ae04b7a25d4874c9c56203ab');
 return Object.freeze(cases);
}
