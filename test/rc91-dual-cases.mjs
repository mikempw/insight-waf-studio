// Independent verify-merge versions of the dual-stack listener choices.
// No VLAN or self IP changes. The declarative member addresses match the nodes.
import {dualVectors} from '../public/rc91-dual-vectors.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function dualCases(){
 assert.equal(arguments.length,0);
 const cases=[];
 const add=(id,commands)=>{
  const addr=i=>commands[i].split(' address ')[1];
  const pool=commands[6].replace('create ltm pool /Common/qa_origin ','')
   .replace('members add {','members {')
   .replace('qa_backend_a:8443 {','qa_backend_a:8443 { address '+addr(4))
   .replace('qa_backend_b:8443 {','qa_backend_b:8443 { address '+addr(5));
  const listener=commands[7].replace('create ltm virtual /Common/qa_vip ','')
   .split(' vlans add ')[0].replace('profiles add {','profiles {');
  const text=[
   'ltm node /Common/qa_backend_a { address '+addr(4)+' }',
   'ltm node /Common/qa_backend_b { address '+addr(5)+' }',
   'ltm pool /Common/qa_origin { '+pool+' }',
   'ltm virtual /Common/qa_vip { '+listener+' }'
  ].join('\n').replaceAll('/Common/qa_','/Common/dual91_')+'\n';
  assert.ok(text.length<1600&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:node|pool|virtual) \/Common\/dual91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  cases.push(Object.freeze({index:cases.length,module:'dual/'+id,text,sha256:sha(text)}));
 };
 for(const {id,commands} of dualVectors()){
  if(id.endsWith('-combined'))continue;
  add(id,commands);
  if(!['four','six'].includes(id))continue;
  const six=id==='six',ip=six?'2001:db8:77::4':'198.18.77.4',net=six?'2001:db8:77::':'198.18.77.0';
  const width=six?128:32,prefix=six?64:29;
  for(const [key,value] of [
   ['domain-net',net+'%0/'+prefix],['domain-host',ip+'%0/'+width],
   ['domain-bits',ip+'%0/'+prefix],['domain-bare',ip+'%0'],
   ['wide',net+'/'+(width+1)],['zero-bits',ip+'/0'],
   ['last-pair',ip+'/'+(width-1)],['last-bits',(six?'2001:db8:77::5':'198.18.77.5')+'/'+(width-1)]
  ])add(id+'-'+key,commands.with(7,commands[7].replace(' source '+net+'/'+prefix+' ',' source '+value+' ')));
 }
 assert.equal(cases.length,58);
 assert.equal(new Set(cases.map(c=>c.text)).size,58);
 assert.equal(sha(JSON.stringify(cases)),'23424ac76d5776843c31521435c591c4a95317183d3ef1eec4b6e046d95c641e');
 return Object.freeze(cases);
}
