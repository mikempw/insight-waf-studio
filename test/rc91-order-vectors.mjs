// Fixed validation-only transactions for the linked HTTPS service. A whole
// batch can be legal even when omitting a delete leaves an object behind.
// The supplied inverse must also be checked separately against the baseline.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';

const digest=rows=>createHash('sha256').update(JSON.stringify(rows)).digest('hex');
const pin='82bf31dd0c35f09be0682f1d6fcd28725bedfeac12c61c3c864da4d19a259d5e';
const objects={
 virtual:'ltm virtual /Common/qa_vip',
 pool:'ltm pool /Common/qa_origin',
 node:'ltm node /Common/qa_backend_a',
 second:'ltm node /Common/qa_backend_b',
 profile:'ltm profile server-ssl /Common/qa_tls',
 vlan:'net vlan /Common/qa_edge'
};

export function orderVectors(){
 assert.equal(arguments.length,0);
 const rows=[];
 for(const scoped of [false,true]){
  // An isolated VLAN has no fixed tag, interfaces or self IPs. The server
  // profile inherits the built-in template. No certificate is imported.
  const forward=[
   ...(scoped?['create '+objects.vlan]:[]),
   'create '+objects.profile+' defaults-from /Common/serverssl',
   'create '+objects.node+' address 192.0.2.81',
   'create '+objects.second+' address 192.0.2.82',
   'create '+objects.pool+' members add { /Common/qa_backend_a:8443 /Common/qa_backend_b:8443 } monitor /Common/https load-balancing-mode round-robin',
   'create '+objects.virtual+' destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_origin '+
    'profiles add { /Common/tcp { context all } /Common/http { context all } /Common/clientssl { context clientside } '+
    '/Common/qa_tls { context serverside } } persist replace-all-with { /Common/cookie { default yes } } '+
    'source-address-translation { type automap }'+(scoped?' vlans add { /Common/qa_edge } vlans-enabled':'')
  ];
  const canonical=['virtual','pool','node','second','profile',...(scoped?['vlan']:[])];
  assert.equal(canonical.length,forward.length);
  // Bind deletes by complete object identity to an earlier create in this
  // same batch, including controls. Never delete an invented wrong target.
  const created=new Set(forward.map(line=>Object.keys(objects).find(key=>
   line==='create '+objects[key]||line.startsWith('create '+objects[key]+' '))));
  assert.deepEqual(created,new Set(canonical));
  function add(stage,remove){
   const id=(scoped?'scoped-':'https-')+stage;
   assert.ok(/^[a-z-]+$/.test(id));
   const remaining=new Set(created);
   const commands=forward.concat(remove.map(key=>{
    assert.ok(remaining.delete(key));
    return 'delete '+objects[key];
   }));
   assert.ok(commands.every(c=>/^(create|delete) (ltm (node|pool|virtual|profile server-ssl)|net vlan) \/Common\/qa_[a-z_]+(?: [a-zA-Z0-9._:/{} -]{1,700})?$/.test(c)));
   rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
  }
  add('forward',[]);
  add('canonical',canonical);
  const probes=['node','pool','profile',...(scoped?['vlan']:[])];
  for(const key of probes)add(key+'-first',[key,...canonical.filter(k=>k!==key)]);
  for(const key of probes)add('leave-'+key,canonical.filter(k=>k!==key));
  add('referenced-pool',['pool']);
 }
 assert.equal(rows.length,20);
 assert.equal(new Set(rows.map(r=>r.id)).size,rows.length);
 assert.equal(new Set(rows.map(r=>digest(r.commands))).size,rows.length);
 assert.equal(digest(rows),pin);
 return Object.freeze(rows);
}
