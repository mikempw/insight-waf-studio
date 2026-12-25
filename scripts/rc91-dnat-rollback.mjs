// Simulate a full creation, then compare with the isolated modification.
// Do not grant appliance evidence for the generated inverse or edit suffix.
import assert from 'node:assert/strict';
import {editInspector} from './rc91-edit-replay.mjs';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';
import {serviceBaseline} from '../public/rc91-edit-baseline.mjs';

export async function checkTranslationRollback(native=false){
 const {inspect}=editInspector(native);
 const counts={reports:0,create:0,edit:0,noChange:0,omissions:0,mutations:0,held:0};
 for(const {commands,id} of dnatVectors()){
  for(const staged of [true,false]){
   const base=staged?labBase:serviceBaseline(commands);
   const change=commands.slice(staged?0:4).join('\n');
   async function verify(script){
    counts.reports++;
    return inspect(base,change,script);
   }
   const tx=await verify();
   if(tx.status!=='PASS'){
    assert.equal(tx.rollback_gate.verified,false,id);
    counts.held++;
    continue;
   }
   if(!tx.change_report.net_changes){
    assert.ok(!staged&&id.endsWith('-reverse'),id);
    counts.noChange++;
    continue;
   }
   assert.equal(tx.rollback_gate.verified,true,id);
   const script=tx.generated_rollback.script,lines=script.trimEnd().split('\n');
   const good=await verify(script);
   assert.equal(good.manual_rollback.matches_baseline,true,id);
   assert.equal(good.rollback_gate.verified,true,id);
   if(staged){
    assert.equal(lines.length,4,id);
    counts.create++;
    for(let i=0;i<lines.length;i++){
     const wrong=await verify(lines.toSpliced(i,1).join('\n')+'\n');
     assert.equal(wrong.status,'FAIL',id);
     assert.equal(wrong.rollback_gate.verified,false,id);
     assert.equal(wrong.manual_rollback.matches_baseline,false,id);
     counts.omissions++;
    }
   }else{
    assert.equal(lines.length,1,id);
    assert.match(lines[0],/^modify ltm virtual \/Common\/qa_vip( translate-(?:address|port) (?:enabled|disabled)){1,2}$/);
    counts.edit++;
    for(const m of script.matchAll(/ (enabled|disabled)\b/g)){
     const alternate=m[1]==='enabled'?'disabled':'enabled';
     const wrong=await verify(script.slice(0,m.index)+' '+alternate+script.slice(m.index+m[0].length));
     assert.equal(wrong.status,'FAIL',id);
     assert.equal(wrong.rollback_gate.verified,false,id);
     assert.deepEqual(wrong.manual_rollback.residual_objects,['ltm virtual /Common/qa_vip'],id);
     counts.mutations++;
    }
   }
  }
 }
 return counts;
}
if(import.meta.main)console.log(await checkTranslationRollback(process.argv.includes('--native')));
