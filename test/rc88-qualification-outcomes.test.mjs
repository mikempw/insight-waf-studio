import test from 'node:test';
import assert from 'node:assert/strict';
import {dashboard} from '../public/qualification.mjs';
import data from '../public/qualification-data.mjs';

function node(tag){
 let value='';
 return {tag,children:[],selectedIndex:0,ownerDocument:{createElement:node},
  setAttribute(k,v){this[k]=v;},prepend(...xs){this.children.unshift(...xs);},
  append(...xs){this.children.push(...xs);},replaceChildren(...xs){this.children=xs;},
  get value(){return tag==='select'?this.children[this.selectedIndex]?.value:value;},
  set value(v){if(tag==='select')this.selectedIndex=this.children.findIndex(c=>c.value===v);else value=v;},
  add(option){this.children.push(option);},
  all(){return [this,...this.children.flatMap(n=>n.all())];}};
}
function dashboardView(t){
 const oldDoc=globalThis.document,oldOption=globalThis.Option;
 t.after(()=>{
  if(oldDoc===undefined)delete globalThis.document;else globalThis.document=oldDoc;
  if(oldOption===undefined)delete globalThis.Option;else globalThis.Option=oldOption;
 });
 globalThis.document={createElement:node};
 globalThis.Option=function(label,value){const n=node('option');n.value=value;n.textContent=label;return n;};
 const root=node('section');
 dashboard(root,data);
 const find=fn=>root.all().find(fn);
 const control=label=>find(n=>n.tag==='label'&&n.textContent===label).children[0];
 const summary=()=>find(n=>n.tag==='summary'&&n.textContent.startsWith('Recorded outcomes'));
 const update=(label,value)=>{
  control(label).value=value;
  assert.equal(control(label).value,value);
  find(n=>n.oninput).oninput();
 };
 const count=()=>find(n=>n.role==='status'&&n.textContent.includes('cases shown')).textContent;
 const reset=find(n=>n.textContent==='Clear evidence filters');
 return {root,control,summary,count,update,reset};
}

test('qualification splits recorded rejections, warnings and inconclusive cases without changing review counts',t=>{
 const {root,summary,count,update}=dashboardView(t);
 assert.match(count(),/25 of 1410 cases shown/);
 assert.match(summary().textContent,/337 rejected .*6 warnings .*1 inconclusive/);
 for(const [label,n,status,advice] of [
  ['MCPD rejection',259,'MCPD_REJECTED','appliance error code'],
  ['Syntax rejection',50,'SYNTAX_REJECTED','declaration syntax'],
  ['Input rejection',28,'INPUT_REJECTED','allowed values'],
  ['Monitor warning',2,'MONITOR_WARNING','interval and timeout'],
  ['APM logging warning',4,'APM_LOG_WARNING','log setting'],
  ['Inconclusive result',1,'INCONCLUSIVE','conclusive result']
 ]){
  update('Outcome',label);
  assert.equal(count(),Math.min(25,n)+' of '+n+' cases shown');
  const visible=root.all().filter(x=>x.tag==='summary'&&x.textContent.includes(status+' / '));
  assert.equal(visible.length,Math.min(25,n));
  assert.ok(root.all().some(x=>x.textContent?.startsWith(label+' ')&&x.textContent.includes(advice)));
 }
 update('Outcome','Rejected');
 assert.equal(count(),'25 of 337 cases shown');
 update('Outcome','Warning or inconclusive');
 assert.equal(count(),'7 of 7 cases shown');
 update('Outcome','Accepted under review');
 assert.equal(count(),'25 of 73 cases shown');
 assert.match(summary().textContent,/0 rejected .*0 warnings .*0 inconclusive/);
});

test('an empty search cannot imply an appliance verdict and clearing filters preserves platform scope',t=>{
 const {control,count,update,reset}=dashboardView(t);
 assert.equal(reset.hidden,true);
 update('Platform','Hardware only');
 update('Outcome','Input rejection');
 update('Search evidence','unobserved case');
 assert.match(count(),/0 of 0 cases shown.*no appliance verdict/);
 assert.equal(reset.hidden,false);
 reset.onclick();
 assert.equal(reset.hidden,true);
 assert.equal(control('Platform').value,'Hardware only');
 assert.equal(control('Outcome').value,'All cases');
 assert.equal(control('Search evidence').value,'');
 assert.equal(count(),'1 of 1 cases shown');
});
