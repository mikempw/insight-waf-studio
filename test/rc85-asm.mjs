// Remediation choices for the recorded ASM holds. Keep the original result,
// including its rollback hold, distinct from the corresponding active control.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {webCases} from './ltm-service.mjs';
import {asmMatrix} from './rc30-asm-services.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const holds=new Set([
 ...webCases.filter(r=>['web/binding/inactive','web/disabled-action'].includes(r.module)),
 ...asmMatrix.filter(r=>r.module.startsWith('asm/inactive/')&&!r.module.endsWith('/declaration'))
].map(r=>r.sha256));

function activeControl(text,disabled){
 const declaration=/^asm policy (\/Common\/\w+) \{ (active|inactive) /m.exec(text);
 assert.equal(declaration?.[2],disabled?'active':'inactive');
 const enable='asm enable policy '+declaration[1];
 if(disabled)return text.replace('asm disable',enable);
 assert.ok(text.includes(enable));
 return text.replace('{ inactive ','{ active ');
}

function guidance(text,disabled){
 const change=disabled
   ?'The action disables web security. To inspect matching requests, change the action to enable the declared active ASM policy.'
   :'The attached ASM policy is inactive. To inspect matching requests, activate the policy and retain the existing binding.';
 if(text.includes('blocking-mode disabled'))return change+' Blocking remains disabled. This control does not demonstrate prevention.';
 if(text.includes('blocking-mode enabled'))return change+' Blocking is enabled. Check for legitimate requests that could be blocked before using this change.';
 return change+' Confirm the intended blocking mode and test representative requests before using this change.';
}

export function asmCorrections(cases,inputs){
 const pending=[];
 const remaining=new Set(holds);
 for(const [id,item] of cases){
   if(item.status!=='ACCEPTED'||item.verdict!=='REVIEW')continue;
   const disabled=item.findings.includes('ASM_DISABLED');
   const inactive=item.findings.includes('ASM_ASSOCIATION');
   if(!disabled&&!inactive)continue;
   assert.notEqual(disabled,inactive,'Ambiguous ASM hold');
   assert.equal(item.rollback,0);
   const text=inputs.get(id);
   const digest=sha(text);
   assert.ok(remaining.delete(digest),'Unrecognized or duplicate ASM hold');
   const context=[item.version,item.build,item.modules];
   assert.equal(id,[...context,digest].join('/'),'Mismatched ASM input');
   const corrected=activeControl(text,disabled);
   const control=[...context,sha(corrected)].join('/');
   const target=cases.get(control);
   assert.ok(target&&control!==id,'Missing matching active ASM control');
   assert.equal(inputs.get(control),corrected,'ASM control input changed');
   assert.deepEqual([target.version,target.build,target.modules],context);
   assert.equal(target.status,'ACCEPTED');
   assert.equal(target.verdict,'PASS');
   assert.equal(target.rollback,1);
   assert.equal(target.nativeRecovery?.method,'live');
   assert.ok(target.nativeRecovery.objects>0&&target.nativeRecovery.objects===target.checkpoint?.prefixes);
   const reference=target.sources[0]?.[1];
   assert.ok(typeof reference==='string'&&reference.trim());
   pending.push([item,{reference,reason:guidance(text,disabled)}]);
 }
 assert.equal(remaining.size,0,'Missing recorded ASM hold');
 assert.equal(pending.length,18);
 for(const [item,correction] of pending)item.correction=correction;
 return pending.length;
}
