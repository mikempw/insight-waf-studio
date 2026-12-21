import test from 'node:test';
import assert from 'node:assert/strict';
import {firewall,layer,attach,detach} from './rc29-afm-layers.mjs';

test('AFM placement targets are distinct and ordered',()=>{
 const matches=[...firewall[2].matchAll(/(qa_\w+) \{ place-after (\w+) action drop ip-protocol (\w+)/g)];
 assert.deepEqual(matches.map(x=>x.slice(1)),[['qa_icmp','last','icmp'],['qa_tcp','qa_icmp','tcp'],['qa_udp','qa_tcp','udp']]);
 assert.equal(firewall[2].split('address-lists add').length-1,3);
 assert.equal(firewall[2].split('port-lists add').length-1,2);
 assert.equal(attach.replace('/Common/qa_guard','none'),detach);
});

for(const step of [1,2,3,4]){
 test('isolated AFM phase '+step+' has a complete cleanup sequence',()=>{
   const {create,remove}=layer(step);
   const keys=new Set();
   for(const cmd of create){
     const type=cmd.slice(cmd.indexOf(' ')+1).split(/(\/Common\/\S+)/).slice(0,2).join('');
     if(cmd.startsWith('publish ')){
       assert.ok(keys.delete(type));
       keys.add(type.replace('/Drafts/','/'));
     }else{
       assert.match(cmd,/^create /);
       assert.ok(!keys.has(type));
       keys.add(type);
     }
   }
   for(const line of remove){
     const name=line.slice(7);
     assert.match(line,/^delete /);
     assert.ok(keys.delete(name),name);
   }
   assert.equal(keys.size,0);
   assert.equal(create.some(c=>c.startsWith('create gtm ')),step>=3);
   assert.equal(create.some(c=>c.startsWith('create asm ')),step===4);
   assert.equal(remove[0],'delete security firewall policy /Common/qa_guard');
 });
}
