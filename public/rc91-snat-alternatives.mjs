// Only for fixed examples. serviceComparison separately checks both original
// rejections and both accepted alternatives against the pinned evidence.
import {snatExamples} from './rc91-snat-examples.mjs';
import {translationsExamples} from './rc91-translations-examples.mjs';
const rows=[...snatExamples(),...translationsExamples()];
const byText=new Map(rows.map(row=>[row.text,row]));
const byId=new Map(rows.map(row=>[row.id,row]));
const fixes=new Map([
 ['named-missing',['named','Reference the declared translation by name. Confirm its address and settings.']],
 ['named-literal',['named','The name and the literal refer to the same address. Keep the named member once.']],
 ['named-shared',['named','Choose a single translation object for this address and verify its settings.']],
 ['named-negative',['named-timeout','Use an unsigned timeout. Check whether 300 seconds suits the application.']],
 ['named-invalid',['named','Use a valid server-side address and verify its availability for translation.']],
 ['named-domain',['named','Compare the same address in the default route domain. Check network isolation before changing a route domain.']],
 ['missing',['pool','Reference the declared translation pool. The backend pool serves a different purpose.']],
 ['no-pool',['pool','Declare the translation pool and attach it to the virtual server. Verify both addresses on the server network.']],
 ['empty',['single','Add a translation member. Confirm address ownership, port capacity and the return route.']],
 ['domain',['single','The address with and without %0 refers to the same endpoint. Keep one unambiguous member.']],
 ['unknown-domain',['single','The example uses the default route domain. Confirm the intended network before changing a route domain.']],
 ['invalid',['single','Use a valid IPv4 address and check that it is reserved for translation on the server network.']]
]);
export function snatAlternative(text){
 const row=byText.get(text);
 if(!row)return null;
 const fix=fixes.get(row.id.slice(row.group.length+1));
 if(!fix)return null;
 const candidate=byId.get(row.group+'-'+fix[0]);
 if(!candidate||candidate.text===text)return null;
 return Object.freeze({id:candidate.id,text:candidate.text,advice:fix[1]});
}

// The varied services have different ports, declarations and addresses.
// Never apply the parent template's repair text to one of these services.
// The caller also checks the full proposal and repair on both lab profiles.
let comparisons;
export async function variedSnatPair(text){
 if(!comparisons){
  const [{novelExamples},{holdoutExamples},{repairsExamples}]=await Promise.all([
   import('./rc91-novel-examples.mjs'),import('./rc91-holdout-examples.mjs'),import('./rc91-repairs-examples.mjs')
  ]);
  const targets=new Map(repairsExamples().map(row=>[row.id,row]));
  const paired=new Map();
  for(const row of [...novelExamples(),...holdoutExamples()]){
   const target=targets.get(row.id+'-repair');
   if(!target||target.group!==row.group||target.text===row.text)continue;
   const key=row.id.split('-').slice(2).join('-');
   if(!fixes.has(key)||paired.has(row.text))throw Error('Unexpected translation comparison');
   const advice=key==='no-pool'?'Declare and attach a translation pool. Verify its address, port capacity and return route.':fixes.get(key)[1];
   paired.set(row.text,Object.freeze([advice,target.text]));
  }
  if(paired.size!==54||paired.size!==targets.size)throw Error('Incomplete translation comparisons');
  comparisons=paired;
 }
 return comparisons.get(text)??null;
}
