// Fixture integrity only. The generators do not assign MCPD outcomes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {snatExamples} from '../public/rc91-snat-examples.mjs';
import {novelExamples} from '../public/rc91-novel-examples.mjs';
import {holdoutExamples} from '../public/rc91-holdout-examples.mjs';

const sha=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const sets=[
 ['novel',novelExamples,'3a7b12ec9a6632744c2690b3e60e3536b6d0c60ce47f07b0113df94529d5710e'],
 ['holdout',holdoutExamples,'3d060853a8f5e9e895ac3cd588253fd6e94c8b0f047ad1e85a63448eebd5b5f6']
];
const groups=['http','tcp','https','waf','access','combined'];
const original=new Map(snatExamples().map(row=>[row.id,row]));
function network(address){
 const parts=/^(192\.0\.2|198\.51\.100|203\.0\.113)\.([1-9]\d{0,2})$/.exec(address);
 assert.ok(parts&&Number(parts[2])<255,address);
 return parts[1];
}

test('both catalogs freeze six groups of twelve, with distinct holdout combinations',()=>{
 const variants=[];
 for(const [part,generate,pin] of sets){
  const rows=generate();
  assert.equal(sha(rows),pin);
  assert.deepEqual(rows,generate());
  assert.throws(()=>generate('custom'));
  assert.throws(()=>{rows[0].text='custom'});
  assert.ok(Object.isFrozen(rows)&&rows.every(Object.isFrozen));
  assert.equal(rows.length,72);
  const perGroup=groups.map(group=>rows.filter(r=>r.group===group).map(row=>{
   assert.deepEqual(Object.keys(row).sort(),['group','id','label','text']);
   const start=group+'-'+part+'-';
   assert.ok(row.id.startsWith(start));
   return row.id.slice(start.length);
  }));
  for(const keys of perGroup){
   assert.equal(keys.length,12);
   assert.equal(new Set(keys).size,12);
   assert.deepEqual(keys,perGroup[0]);
   for(const key of ['pool','late','missing','no-pool','empty','ipv6','unknown-domain'])assert.ok(keys.includes(key));
  }
  variants.push(perGroup[0]);
 }
 assert.deepEqual(variants[1].filter(key=>!variants[0].includes(key)),['omitted','pool-only','auto-pool','none-pool','mixed']);
});

test('reversing only name, documentation address and port substitutions recovers every original declaration',()=>{
 const ids=new Set(original.keys()),texts=new Set([...original.values()].map(r=>r.text));
 const prefixes=new Set(),ports=new Set(),services=new Set();
 for(const [part,generate] of sets){
  const nodes=new Set(),translations=new Set();
  for(const {id,group,label,text} of generate()){
   assert.ok(!ids.has(id)&&!texts.has(text),id);
   ids.add(id);
   texts.add(text);
   const template=original.get(id.replace('-'+part+'-','-'));
   assert.equal(label,template.label);
   assert.equal(group,template.group);
   const [,prefix,vip,listenerPort]=text.match(/^ltm virtual \/Common\/([a-zA-Z][a-zA-Z0-9_]*_)service \{ destination \/Common\/([0-9.]+):(\d+) /m);
   assert.ok(!prefixes.has(prefix)&&!services.has(vip));
   prefixes.add(prefix);
   services.add(vip);
   for(const line of text.trimEnd().split('\n')){
    const name=line.split(' /Common/')[1].split(' ')[0];
    assert.ok(name.startsWith(prefix)&&/^[A-Za-z][A-Za-z0-9_]{0,61}$/.test(name),name);
   }
   const members=[...text.matchAll(/\/Common\/(\w+):(\d+) \{ address ([0-9.]+) \}/g)];
   assert.deepEqual(members.map(m=>m[1]),[prefix+'a',prefix+'b']);
   const memberPort=members[0][2];
   assert.equal(memberPort,members[1][2]);
   for(const port of [listenerPort,memberPort]){
    assert.ok(Number(port)>1024&&Number(port)<=65535&&port!=='8080'&&!ports.has(port));
    ports.add(port);
   }
   const names=new Map([[vip,'198.51.100.100']]);
   for(const [i,m] of members.entries()){
    const ip=m[3];
    assert.ok(!nodes.has(ip)&&network(ip)!==network(vip));
    nodes.add(ip);
    names.set(ip,'192.0.2.'+(81+i));
   }
   const pool=text.match(/^ltm snatpool .* members \{ ([^}]+) \}/m);
   const distinct=new Set(pool?.[1].split(' ').map(s=>s.split('%')[0])??[]);
   for(const ip of distinct){
    if(ip==='2001:db8:2::25')continue;
    assert.ok(!translations.has(ip)&&network(ip)!==network(vip)&&network(ip)!==network(members[0][3]));
    translations.add(ip);
    names.set(ip,'192.0.2.'+(names.size===3?25:26));
   }
   const recovered=text.replaceAll('/Common/'+prefix,'/Common/snat91_')
    .replace(':'+listenerPort+' ',['http','tcp'].includes(group)?':80 ':':443 ')
    .replaceAll(':'+memberPort+' ',':8080 ')
    .replace(/\b(?:\d+\.){3}\d+\b/g,ip=>names.get(ip));
   assert.equal(recovered,template.text,id);
  }
  assert.equal(nodes.size,144);
  assert.equal(translations.size,part==='novel'?60:84);
 }
 assert.equal(prefixes.size,144);
 assert.equal(services.size,144);
 assert.equal(ports.size,288);
});
