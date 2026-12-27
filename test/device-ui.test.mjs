// Exercise event handlers in Node with small DOM doubles, no browser dependency.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {devices} from '../public/devices.mjs';
import {ingest} from '../public/import.mjs';

class Element{
  constructor(tag,text=''){this.tag=tag;this.textContent=text;this.value='';this.children=[];this.files=[]}
  append(...children){this.children.push(...children)}
  replaceChildren(...children){this.children=children}
  querySelectorAll(tag){
    return this.children.flatMap(c=>[...(c.tag===tag?[c]:[]),...c.querySelectorAll(tag)]);
  }
  scrollIntoView(){}
  focus(){}
}

test('in-app form, error recovery, policy filter and opening a device copy',async()=>{
  const html=readFileSync('public/index.html','utf8');
  const ids=[...html.matchAll(/ id="([\w-]+)"/g)].map(m=>m[1]);
  const elements=new Map(ids.map(id=>[id,new Element('input')]));
  assert.equal(ids.length,elements.size);
  const $=id=>{assert(elements.has(id),id+' missing from index');return elements.get(id)};
  for(const file of ['public/app.mjs','public/devices.mjs']){
    for(const m of readFileSync(file,'utf8').matchAll(/\$\('([\w-]+)'\)/g))$(m[1]);
  }
  const d={id:'one',host:'lab.example.test',name:'Lab',connected:true};
  const rows=[{id:'a',name:'portal',partition:'Common',mode:'transparent'}];
  let opened,requests=0;
  const handlers=devices({$,el:(tag,text)=>new Element(tag,text),canReplace:()=>true,
    openCopy:(raw,label)=>{opened={policy:ingest(raw),label}},
    api:async(path,body)=>{
      if(path==='bigip/probe'){
        assert.deepEqual(body,{host:d.host,name:'',tlsName:''});
        return {sources:[],certificate:{trusted:true}};
      }
      if(path==='bigip/connect'){
        assert.equal(body.host,d.host);
        if(++requests===1)throw Error('Certificate verification failed.');
        assert.equal(body.token,'secret');
        return {sources:[d],rows,id:d.id};
      }
      assert.equal(path,'bigip/export');
      assert.deepEqual(body,{id:d.id,policy:'a',format:'json'});
      return {sources:[d],raw:readFileSync('samples/portal.json','utf8')};
    }});
  $('addSource').onclick();
  $('sourceHost').value=d.host;
  $('sourceUser').value='user';
  $('sourcePassword').value='secret';
  await $('sourceConnect').onclick();
  assert.equal($('sourceTLS').open,true);
  assert.equal($('sourcePassword').value,'');
  $('sourceMethod').value='token';$('sourceMethod').onchange();
  $('sourceToken').value='secret';
  await $('sourceConnect').onclick();
  assert.equal($('sourceToken').value,'');
  assert.equal($('policyPanel').hidden,false);
  $('sourceFilter').value='missing';$('sourceFilter').oninput();
  assert.equal($('sourceRows').querySelectorAll('button').length,0);
  $('sourceFilter').value='portal';$('sourceFilter').oninput();
  $('sourceFormat').value='json';
  const b=$('sourceRows').querySelectorAll('button')[0];
  assert.equal(b.textContent,'Open in editor');
  b.onclick();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(opened.policy.format,'json');
  assert.equal(opened.label,'lab.example.test / portal');
  handlers.clear();
  assert.equal($('sourceRows').children.length,0);
});

test('an inspection-only device cannot be selected as a WAF target',async()=>{
 const elements=new Map([...readFileSync('public/index.html','utf8').matchAll(/ id="([\w-]+)"/g)].map(m=>[m[1],new Element('input')]));
 const $=id=>elements.get(id);
 const d={id:'two',host:'app.example.test',name:'Lab',connected:true,waf:'unprovisioned'};
 const handlers=devices({$,el:(tag,text)=>new Element(tag,text),create:assert.fail,
  api:async path=>path==='bigip/probe'?{sources:[],certificate:{trusted:true}}:{id:d.id,sources:[d],rows:[],waf:d.waf}});
 $('addSource').onclick();
 $('sourceHost').value=d.host;
 $('sourceUser').value='user';
 $('sourcePassword').value='test';
 await $('sourceConnect').onclick();
 assert.match($('sourceInfo').textContent,/inspection only/i);
 assert.match($('sourceNewTitle').textContent,/not provisioned/);
 assert.equal($('sourceNew').hidden,true);
 $('sourceNew').onclick();
 assert.deepEqual(handlers.connected(),[]);
});
