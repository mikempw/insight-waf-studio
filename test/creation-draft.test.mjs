import {test} from 'node:test';
import assert from 'node:assert/strict';
import {creationDraft} from '../public/creation-draft.mjs';
import {defaults,compile} from '../public/policy.mjs';

function tab(){
  const map=new Map();
  return {getItem:k=>map.get(k)??null,setItem:(k,v)=>map.set(k,v),removeItem:k=>map.delete(k)};
}
const raw=JSON.stringify(compile(defaults()));
const draft={step:'review',name:'customer-portal',target:'saved-device',raw,original:raw};
test('tab recovery persists only creation state, leaves authentication alone and clears explicitly',()=>{
  const local=tab(),open=()=>creationDraft(()=>local);
  local.setItem('studio.session','session');
  open().save({...draft,ticket:'secret',token:'secret',approval:'secret',traffic:'secret',connection:{password:'secret'}});
  const restored=open();
  assert.equal(restored.current.raw,raw);
  assert(!JSON.stringify(restored.current).includes('secret'));
  assert.equal(creationDraft(tab).current,null);
  restored.clear();
  assert.equal(open().current,null);
  assert.equal(local.getItem('studio.session'),'session');
});
test('quota failure retains the newest draft in memory and removes stale recovery data',()=>{
  const local=tab(),state=creationDraft(()=>local);
  state.save(draft);
  local.setItem=()=>{throw Error('quota')};
  state.save({...draft,step:'protect',endpoint:'/latest'});
  assert.equal(state.current.endpoint,'/latest');
  assert.match(state.warning,/memory/);
  assert.equal(creationDraft(()=>local).current,null);
});
test('damaged recovery data and non-creation steps cannot trigger actions',()=>{
  const local=tab();
  for(const change of [{step:'stage'},{step:'target'},{step:'deploy'},{raw:'{}'},{target:'../other'},{original:'broken'}]){
    creationDraft(()=>local).save({...draft,...change});
    const state=creationDraft(()=>local);
    assert.equal(state.current,null);
    assert.match(state.warning,/Could not read/);
  }
});
