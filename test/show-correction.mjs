// Local inspection only. No input is evaluated as a device command.
import {audit,label} from './historical-audit.mjs';
import {transactions} from './rc29-historical.mjs';

const [suite,module,index,...extra]=process.argv.slice(2);
const match=audit.find(({source:r})=>r.suite===suite&&r.module===module&&String(r.index)===index);
if(!match||extra.length){
 console.error('Choose a source from HISTORICAL-CONTROLS.md. Example: node test/show-correction.mjs ve-verdicts analytics 2');
 process.exitCode=1;
}else{
 const {source,target,reason}=match;
 console.log(label(source),source.status,...source.codes);
 console.log(source.text??'[quarantined input withheld]');
 console.log(reason);
 if(!target){
   console.log('BLOCKED — no safe native validation control');
 }else if(target.status==='LIVE_ONLY'){
   console.log('LIVE ONLY - see test/'+target.suite+'.json');
   console.log('The sandbox required explicit cleanup of two archives. Studio blocks validation and deployment.');
 }else if(target.status==='DISCARDED'){
   console.log(target.suite,'— validated and discarded on the provisioned VE');
   console.log(target.module==='afm'?transactions.afm.join('\n'):'create '+source.text.trim().replace(' { ',' ').replace(' }',''));
 }else{
   console.log(label(target),'— accepted merge with',target.provisioned.join(', '));
   if(target.templateSha256)console.log('Template only. The disposable bind value was generated on the VE.');
   console.log(target.text);
 }
}
