import test from 'node:test';
import assert from 'node:assert/strict';
import {dashboard} from '../public/qualification.mjs';
import snapshot from '../public/qualification-data.mjs';

const {rows}=snapshot;
function node(tag){
 return {tag,children:[],selectedIndex:0,value:'',ownerDocument:{createElement:node},
  setAttribute(k,v){this[k]=v;},prepend(...xs){this.children.unshift(...xs);},
  append(...xs){this.children.push(...xs);},replaceChildren(...xs){this.children=xs;},
  add(option){if(!this.children.length)this.value=option.value;this.children.push(option);},
  all(){return [this,...this.children.flatMap(n=>n.all())];},
  labels(){return this.all().filter(n=>n.tag!=='option').map(n=>n.textContent).join(' ');}};
}
function view(records,filter){
 const oldDoc=globalThis.document,oldOption=globalThis.Option;
 try{
  globalThis.document={createElement:node};
  globalThis.Option=function(textContent,value){return {...node('option'),textContent,value}};
  const root=node('section');
  dashboard(root,{rows:records,fields:{},topics:0});
  if(filter){
   const select=root.all().find(n=>n.tag==='label'&&n.textContent==='Outcome').children[0];
   select.selectedIndex=select.children.findIndex(o=>o.value===filter);
   root.all().find(n=>n.oninput).oninput();
  }
  return root.labels();
 }finally{
  if(oldDoc===undefined)delete globalThis.document;else globalThis.document=oldDoc;
  if(oldOption===undefined)delete globalThis.Option;else globalThis.Option=oldOption;
 }
}

test('all 66 structural matches state the strict rollback limitation',()=>{
 const structural=rows.filter(r=>r.structural===true);
 assert.equal(structural.length,66);
 for(const r of structural){
  const text=view([r]);
  assert.doesNotMatch(text,/empty lab baseline|Offline rollback verified/);
  assert.match(text,/synthetic baseline after replay. Strict rollback remains unverified/);
 }
});

test('stale pass flags cannot promote a case in the counts, row label or verified filter',()=>{
 const pass=rows.find(r=>r.rollback===1);
 assert.match(view([pass],'Verified rollback'),/Offline rollback verified/);
 for(const patch of [{verdict:'REVIEW'},{status:'MCPD_REJECTED'},{structural:true},{reviewAction:'alternative'},
  {rollback:true},{checkpoint:null},{checkpoint:{prefixes:1,updated:2}},{findings:['ROLLBACK_REQUIRED']}]){
  const item={...pass,...patch};
  assert.doesNotMatch(view([item]),/Offline rollback verified/);
  assert.match(view([item],'Verified rollback'),/0 of 0 cases shown/);
  if(item.status==='ACCEPTED')assert.match(view([item],'Accepted under review'),/0 of 1 accepted cases passed strict offline rollback. 1 needs review/);
 }
});

test('a correction must resolve to one accepted rollback in the original context',()=>{
 const original=rows.find(r=>r.validation88?.alternative&&!r.validation88.matching);
 const target=rows.find(t=>t.sources.some(s=>s[1]===original.correction.reference));
 const text=view([original,target]);
 assert.match(text,/Different provisioning only/);
 assert.match(text,/Earlier VE testing confirmed object removal on asm,gtm,ltm/);
 assert.match(text,/View alternative rollback/);
 for(const records of [[],[target,target],[{...target,modules:'asm,ltm'}],[{...target,rollback:0}],[{...target,verdict:'REVIEW'}]]){
  assert.doesNotMatch(view([original,...records]),/Earlier VE testing confirmed object removal|View alternative rollback/);
 }
 const unknown=structuredClone(original);
 unknown.validation88.alternative.flow='UNRESOLVED_POOL';
 assert.match(view([unknown,target]),/modeled route is unconfirmed/);
});

test('a rejected case cannot claim rollback from an absent or downgraded remedy',()=>{
 const rejected=rows.find(r=>r.remedies?.some(f=>f.rollback===true));
 const remedy=rejected.remedies.find(f=>f.rollback===true);
 const target=rows.find(t=>t.sources.some(s=>s[1]===remedy.target));
 assert.match(view([rejected,target]),/View corrected case/);
 assert.doesNotMatch(view([rejected]),/View corrected case|Offline rollback verified/);
 assert.doesNotMatch(view([rejected,{...target,verdict:'REVIEW'}]),/Offline rollback verified/);
});

test('merge badges require matching release, provisioning flags and credential context',()=>{
 const row=rows.find(r=>r.reviewAction==='credentials');
 for(const field of ['validation87','validation88']){
  const title=field==='validation87'?/RC\.87 recorded merge check/:/RC\.88 VE validation/;
  assert.match(view([row]),title);
  for(const patch of [{matching:!row[field].matching},{profiles:[]},{profiles:['unknown']},{template:false}]){
   assert.doesNotMatch(view([{...row,[field]:{...row[field],...patch}}]),title);
  }
  assert.doesNotMatch(view([{...row,build:'0.0.26'}]),title);
 }
});
