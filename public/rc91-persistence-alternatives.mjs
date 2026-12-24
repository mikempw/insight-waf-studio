// Fixed examples only. The comparison layer separately requires exact
// rejection and acceptance receipts for both original module profiles.
import {persistenceExamples} from './rc91-persistence-examples.mjs';
import {derivedExamples} from './rc91-derived-examples.mjs';
const rows=[...persistenceExamples(),...derivedExamples()];
const originals=new Map(rows.map(r=>[r.text,r]));
const targets=new Map(rows.map(r=>[r.id,r]));
const fixes=new Map([
 ['custom-reverse',['custom-source','Keep the derived source address primary and remove the derived cookie fallback and its definition.']],
 ['missing-parent',['custom-cookie','Compare a cookie profile derived from the built-in cookie parent. Check any settings you expected to inherit.']],
 ['missing-source',['custom-source','Compare a profile derived from the built-in source address parent. Review the inherited settings.']],
 ['wrong-cookie',['custom-cookie','Derive the cookie profile from a cookie parent instead of a source address profile.']],
 ['wrong-source',['custom-source','Use a source address parent for the derived source address profile.']],
 ['same-type',['custom-cookie','Keep the derived cookie profile and remove the second cookie attachment.']],
 ['same-kind',['custom-source','Keep the derived source address profile and remove the second profile of that type.']],
 ['same-kind-fallback',['custom-source','Remove the second source address profile as fallback. Both profiles use the same persistence type.']],
 ['reverse',['source','Remove the cookie fallback and keep the default source address profile.']],
 ['same-cookie',['cookie','Keep only one cookie profile. It cannot also serve as a fallback.']],
 ['same-source',['source','Keep source address as the default and remove the duplicate fallback.']],
 ['only-cookie',['cookie','Use cookie persistence as the primary profile. A fallback requires a primary.']],
 ['only-source',['source','Make source address the primary profile instead of using a fallback alone.']],
 ['missing',['source','The referenced primary is absent. Compare a built-in source address profile. Confirm the intended session behavior.']],
 ['missing-fallback',['fallback','Replace the missing fallback with source address persistence. Check clients that share an address.']],
 ['two',['first','Choose cookie as the single default and retain the source address profile as a secondary attachment.']]
]);
const tcpDerived=new Set(['custom-cookie','custom-fallback','missing-parent','wrong-cookie','cookie-chain','cookie-parent-last','late-cookie','same-type']);
const tcpCookie=new Set(['cookie','fallback','same-cookie','only-cookie','missing-fallback','two','implicit','first','second','duplicate','unset','implicit-cookie']);

export function persistenceAlternative(text){
 const row=originals.get(text);
 if(!row)return null;
 const {group}=row,key=row.id.slice(group.length+1);
 const fix=group==='tcp'&&tcpDerived.has(key)?
  ['custom-source','Compare one derived source address profile for TCP. This replaces cookie-based affinity and its parent settings. Review clients sharing an address.']:
  group==='tcp'&&tcpCookie.has(key)?
  ['source','Keep the TCP-only service and compare source address persistence. A cookie requires HTTP. Clients behind the same address may share an origin.']:
  fixes.get(key);
 if(!fix)return null;
 const target=targets.get(group+'-'+fix[0]);
 if(!target||target.text===text)return null;
 return Object.freeze({id:target.id,text:target.text,advice:fix[1]});
}
