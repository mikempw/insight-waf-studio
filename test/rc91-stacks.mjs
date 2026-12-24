// Offline only. Bind reviewed declarations to one HTTPS virtual server.
// The DNS pool uses the virtual server's address as a static fallback.
// No transaction, network call, provisioning change or runtime assumption.
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';

const hash=s=>createHash('sha256').update(s).digest('hex');
function source(catalog,index,pin){
 const row=catalog[index];
 assert.equal(row.index,index);
 const text=row.text;
 assert.ok(typeof text==='string'&&text.endsWith('\n')&&hash(text)===pin);
 return text.slice(0,-1).split('\n');
}
function fragment(line,pattern){
 const hit=line.match(pattern);
 assert.ok(hit&&hit[0].length);
 return hit[0];
}

export function stacks(catalog){
 assert.equal(arguments.length,1);
 const cross=source(catalog,101,'40ebaecc9367b9e07be08754de9903486d7deddf8ed81a1dd83c240d0c834da8');
 const access=source(catalog,776,'9d8a954732f54c367256c8653f447b5403020c59d1d81ed0757dc481ab3de823');
 const network=source(catalog,611,'aaa4ff6473a46e3a51152cfd0d30828b1b7391c785fc2f9b563a9fbcb5f5743f');
 const service=cross.at(-1);
 assert.deepEqual(cross.slice(9,12),access.slice(2,5));
 assert.deepEqual(cross.slice(9,12),network.slice(1,4));
 const apm=fragment(access.at(-1),/ \/Common\/qa_access \{ \}/);
 const vlan=fragment(network.at(-1),/ vlans \{ \/Common\/qa_vlan \} vlans-enabled/);
 const rows=[];
 function add(module,lines){
  const text=lines.join('\n').replaceAll('/Common/qa_','/Common/st91_')+'\n';
  assert.ok(!/['\r\0@]|password|credential|secret|\b(?:vcmp|ilx|provision)\b|ltm rule/i.test(text));
  assert.ok(text.length<=4096&&lines.every(line=>/^(?:ltm |net vlan |asm policy |apm |security firewall |gtm )/.test(line)));
  rows.push(Object.freeze({index:rows.length,module,text,sha256:hash(text)}));
 }
 // Each mask has a reference followed by exactly one broken link.
 for(let mask=0;mask<32;mask++){
  const [asm,apmOn,afm,gtm,net]=[1,2,4,8,16].map(bit=>!!(mask&bit));
  const keys=['ltm','tls'],lines=[];
  let virtual=service;
  const targets=[['pool','pool /Common/qa_pool profiles']];
  if(asm){
   keys.push('asm');lines.push(cross[7],cross[8]);
   targets.push(['asm','asm enable policy /Common/qa_guard']);
  }else{
   virtual=virtual.replace(' /Common/websecurity { }','').replace(' policies { /Common/qa_enforce { } }','');
  }
  if(apmOn){
   keys.push('apm');lines.push(access[0],access[1]);
   virtual=virtual.replace(' } persist {',apm+' } persist {');
   targets.push(['apm','{ access-policy /Common/qa_ap ']);
  }
  if(afm){
   keys.push('afm');lines.push(cross[5]);
   targets.push(['afm','fw-enforced-policy /Common/qa_edge']);
  }else virtual=virtual.replace(' fw-enforced-policy /Common/qa_edge','');
  if(gtm){keys.push('gtm');lines.push(cross[0],cross[1])}
  if(net){
   keys.push('net');lines.push(network[0]);
   virtual=virtual.slice(0,-2)+vlan+' }';
  }
  lines.push(cross[6],...cross.slice(9,12),virtual);
  const module=keys.join('+');
  add(module,lines);
  // Rotate the missing reference across the active policy types and pool.
  const [name,needle]=targets[(mask>>3)%targets.length];
  assert.equal(lines.join('\n').split(needle).length,2);
  const missing=needle.replace(/qa_[a-z]+/,'qa_missing');
  add(module+'/missing-'+name,lines.map(line=>line.replace(needle,missing)));
 }
 assert.equal(rows.length,64);
 assert.equal(new Set(rows.map(row=>row.sha256)).size,rows.length);
 assert.equal(hash(JSON.stringify(rows)),'495785acfb45a14ca032850f817123869e1dc45ac6cdc29c83039515d880bd0e');
 return Object.freeze(rows);
}
