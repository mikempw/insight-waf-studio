// Fixed fixtures for discarded validation. The first two spellings are the original controls.
// The last two test token boundaries around the same fixed HTTP hook.
// Neither candidate has a clean verdict. Never relax the production
// grammar or translate a successful merge into a transaction verdict.
import {createHash} from 'node:crypto';
import {fixedRuleControls} from '../lib/fixed-rule106.mjs';

const key='ltm rule /Common/qa_rule';
const body='when HTTP_REQUEST { return }';
const check=ok=>{if(!ok)throw Error('IRULE_DIAGNOSTIC_SCOPE')};
export function iruleVectors(){
 check(arguments.length===0&&fixedRuleControls.detached===key+' {\n    '+body+'\n}\n');
 const rows=[
  ['irule','{ '+body+' }'],
  ['irule-body',body],
  ['irule-compact','{'+body+'}'],
  ['irule-quoted','"'+body+'"']
 ];
 return Object.freeze(rows.map(([id,token])=>Object.freeze([id,'create '+key+' '+token,'delete '+key])));
}
export function iruleScope(){
 check(arguments.length===0);
 return createHash('sha256').update(JSON.stringify(iruleVectors())).digest('hex');
}
