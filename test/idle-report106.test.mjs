import {test} from 'node:test';
import assert from 'node:assert/strict';
import {taskComparison} from '../public/task-comparison.mjs';
import {matchesIdleControls} from '../lib/additional-qualification106.mjs';
import controls from '../evidence/idle-106-http.json' with {type:'json'};
import record from '../evidence/additional-106-live.json' with {type:'json'};

test('read-only statistics summary matches the pinned paired control intervals',()=>{
 assert.ok(matchesIdleControls(controls,record));
 const rows=controls.records;
 const sum=key=>rows.reduce((total,r)=>total+Number(r.after[key])-Number(r.before[key]),0);
 const sent=rows.reduce((total,r)=>total+r.samples.plain.length+r.samples.traced.length,0);
 const display=[];
 function el(tag,label){
  if(label)display.push(label);
  return {setAttribute(){},append(){},replaceChildren(){}};
 }
 taskComparison({module:'analytics',task:'Statistics',content:el('div'),el,drafts:new Map()});
 assert.equal(sum('connections'),sent);
 assert.ok(display.includes(sum('requests')+' of '+sent+' requests matched the TMM counters'));
 assert.ok(display.some(v=>v.includes(rows.length+' intervals')));
 assert.ok(display.some(v=>v.includes(controls.idleSeconds+' idle seconds')));
 assert.ok(!display.some(v=>v.includes('Add to change plan')));
});
