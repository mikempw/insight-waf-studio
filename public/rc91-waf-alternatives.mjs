import {wafExamples} from './rc91-waf-examples.mjs';

import {guardExamples} from './rc91-guard-examples.mjs';
const rows=[...wafExamples(),...guardExamples()];
const suggestions={
 'no-http':'Restore the HTTP profile alongside Web Security.',
 'no-websecurity':'Attach Web Security alongside the HTTP profile.',
 'no-filters':'Attach both HTTP and Web Security profiles on the TCP listener.',
 'missing-policy':'Select the active WAF policy declared in this example.',
 'missing-attachment':'Attach the LTM policy declared with this service.',
 'missing-pool':'Select the declared shop pool and verify that it is the intended destination.',
 'no-asm-control':'Include ASM in controls for the security action.',
 'no-forwarding-control':'Include forwarding as well as ASM in controls for a combined rule.',
 'requires-tcp':'Require HTTP on the policy that selects the WAF.',
 inactive:'Review the active policy and confirm its publication before relying on protection.',
 'conflicting-actions':'Keep a single ASM enable action. Check the intended exclusions before removing any disable action.',
 draft:'Compare the normal policy declaration. Confirm publication on the intended target.',
 'all-match':'Compare a first-match strategy. Test overlapping rules before deciding which action should take precedence.',
 'best-match':'Compare a first-match strategy. Test overlapping rules before deciding which action should take precedence.'
};
// Only offer a verified pair through serviceComparison. Never replace a
// selected draft or change the transport as a side effect of a suggestion.
export function wafAlternative(text){
 const row=rows.find(r=>r.text===text);
 if(!row)return null;
 const [family,...parts]=row.id.split('-');
 const guarded=parts[0]==='guard';
 if(guarded)parts.shift();
 const tls=parts[0]==='https';
 const variant=parts.join('-');
 const key=parts.slice(tls?1:0).join('-');
 const advice=[];
 const detail=suggestions[key];
 if(typeof detail==='string'&&(!['draft','best-match','all-match'].includes(key)||guarded))advice.push(detail);
 let target=tls?'https':'standard';
 if(family!=='global'){
  target=tls?'guard-https':'default-enable';
  if(key==='pool-only')target='guard-pool-and-waf';
  if(!guarded){
   if(['by-host','forward-first','reverse-attachments','late-declaration','best-match','all-match'].includes(variant)){
    target='guard-'+variant;
   }
   if(key==='disable'){
    target='except-shop';
    advice.push('This comparison preserves an explicit shop exception. Remove the disable action if the shop also needs WAF protection.');
   }
   if(key==='inactive')advice.push('The comparison uses an active policy.');
   if(key==='transparent')advice.push('The comparison turns on blocking. Verify the impact before using it.');
   if(key==='unattached')advice.push('Attach the policy to the virtual server.');
   if(key==='draft')advice.push('Check publication of the attached policy.');
  }
  advice.push('End the rules with an unconditional ASM enable action. Review the effect on requests outside the shop.');
 }
 const replacement=rows.find(r=>r.id===family+'-'+target);
 return replacement&&row!==replacement&&advice.length?[advice.join(' '),replacement.text]:null;
}
