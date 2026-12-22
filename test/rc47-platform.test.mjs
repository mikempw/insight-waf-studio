import {test} from 'node:test';
import assert from 'node:assert/strict';
import {render} from './rc47-platform.mjs';

test('platform scope rejects unknown operations before transport',async()=>{
 for(const s of [undefined,'enable-ltm','ntp;foo','disable-sslo\n','constructor'])
  await assert.rejects(render(s));
});
test('fixed platform exercise checks visibility, state and recovery before success',async()=>{
 for(const action of ['ntp','analytics','schedule','schedule-provisioned']){
  const {script,provisioning,id}=await render(action);
  assert.equal(provisioning,false);
  assert.ok(script.includes(id.split('/')[2]));
  if(action==='analytics')assert.ok(script.includes("grep -Fxq 'analytics global-settings { }'"));
  let pos=0;
  for(const marker of ['Standalone ', 'Failover active','list net vlan','read_value()', 'exit 74','exit 75','trap ','modify ','exit 77','exit 78','restore || exit 79','trap - EXIT','echo RESTORED']){
   const next=script.indexOf(marker,pos);
   assert.ok(next>=pos,marker);
   pos=next+marker.length;
  }
 }
});
test('module provisioning requests cannot certify restoration',async()=>{
 for(const action of ['enable-sslo','disable-sslo','enable-urldb','disable-urldb']){
  const {script,provisioning}=await render(action);
  assert.equal(provisioning,true);
  assert.ok(script.includes('modify sys provision '+action.split('-')[1]+' level '+(action.startsWith('enable')?'nominal':'none')));
  assert.match(script,/echo REQUESTED/);
  assert.doesNotMatch(script,/RESTORED/);
 }
});
