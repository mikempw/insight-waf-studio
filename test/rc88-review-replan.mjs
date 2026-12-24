// Test fixtures only. A different declaration is a new proposal. This cannot
// repair an interrupted transaction or reproduce runtime policy contents.
import assert from 'node:assert/strict';

const declarations=text=>text.split(/(?=^(?:ltm|asm|apm|gtm) )/gm);
const identity=line=>line.split(' {')[0];
const nameOf=line=>identity(line).split(' ').at(-1);
const replaceable=/^(?:asm policy|ltm policy|ltm rule|apm policy access-policy|gtm pool a) /;

// Called only after the reviewed digest and the blocked case have been
// checked. Preserve original dependencies byte for byte. Never invent an
// inverse for the old orphan. Use a new name solely for occupied declarations
// whose existing contents cannot be modeled by the creation-only verifier.
export function replanFixture(base,text,survivors){
 assert.match(text,/^(?:asm policy |apm policy access-policy |gtm pool a )/);
 assert.ok(survivors.length&&survivors.length<text.length);
 assert.ok(!base.includes('/Common/rc88_')&&!text.includes('/Common/rc88_'));
 const parts=declarations(text),existing=declarations(survivors);
 assert.deepEqual(parts.filter(p=>existing.includes(p)),existing);
 assert.equal(new Set(parts.map(identity)).size,parts.length);
 const names=new Map();
 for(const part of existing){
  if(!replaceable.test(part)){
   assert.match(part,/^ltm (?:pool|node) /);
   continue;
  }
  const old=nameOf(part);
  assert.match(old,/^\/Common\/qa_[a-z_]+$/);
  assert.equal(parts.filter(p=>nameOf(p)===old).length,1);
  names.set(old,old.replace('/qa_','/rc88_'));
 }
 assert.ok(names.size);
 const change=parts.filter(p=>!existing.includes(p)||names.has(nameOf(p))).join('')
  .replace(/\/Common\/qa_[a-z_]+(?=\s)/g,key=>names.get(key)??key);
 const baseline=base+survivors;
 const created=declarations(change).map(identity);
 assert.equal(new Set(created).size,created.length);
 for(const key of created)assert.ok(!baseline.includes(key+' {'));
 for(const old of names.keys())assert.ok(!change.includes(old+' '));
 return {baseline,change,created};
}
