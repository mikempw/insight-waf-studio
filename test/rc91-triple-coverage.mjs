// Fixed files only. A co-declaration does not prove traffic behavior.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {combinations} from './rc91-combinations.mjs';
import {tripleCases} from './rc91-triples.mjs';
const hash=text=>createHash('sha256').update(text).digest('hex');
export const plan='41c7e93be12dae02e215a6d681d010a42dd2cc9dc382fd4bbd33e278cc29882f';
const families=[
 ['ltm',1123,1085],['asm',1078],['apm',1121,1052],['afm',1106,1104],
 ['gtm',1059,1061],['sslo',1122],['cgnat',1110,1109],['pem',1113],
 ['avr',1108,1100],['irules',1090,1091],['tls',1088,1089],['net',1086,1087],
 ['sys',1096],['cm',1093,1094],['auth',1095],['dos',1115],['fps',1114],
 ['url-db',1119,1120]
];

export function familyCases(catalog){
 const compose=ids=>ids.map(i=>catalog[i].text).join('').replaceAll('/Common/qa_','/Common/rc91_');
 const references=[],controls=[];
 const pairs=combinations(catalog,'pairs');
 function add(group,fault,ids){
  const change=compose(ids);
  assert.ok(change.length<2048&&change.endsWith('\n')&&!/['"\r\0@]|password|credential|secret|admin-dn|\b(?:vcmp|ilx)\b/i.test(change));
  const duplicate=ids.includes(1123)&&ids.includes(1091);
  const label=group+(fault?' bad='+fault:'');
  const row=Object.freeze({group,fault,duplicate,label,ids:Object.freeze(ids),change,sha256:hash(change)});
  (fault?controls:references).push(row);
 }
 for(let i=0;i<families.length;i++)for(let j=i+1;j<families.length;j++){
  const [a,first]=families[i],[b,second]=families[j];
  assert.equal(pairs.find(r=>r.module===a+'+'+b)?.text,compose([first,second]));
  for(let k=j+1;k<families.length;k++){
   const triple=[families[i],families[j],families[k]];
   const group=triple.map(([family])=>family).join('+');
   const ids=triple.map(([,id])=>id);
   add(group,null,ids);
   // Exercise every available fault independently. When none exists the
   // extra missing TLS parent is a separate control, never a fourth success.
   let applied=0;
   for(const [at,[family,,bad]] of triple.entries())if(bad){
    add(group,family,ids.with(at,bad));
    applied++;
   }
   if(!applied)add(group,'missing-tls',[...ids,1089]);
  }
 }
 const rows=[...references,...controls];
 assert.equal(hash(JSON.stringify(rows.map(r=>[r.label,r.ids,r.sha256]))),plan);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,rows.length);
 return Object.freeze(rows);
}


export const coverageParts=Object.freeze(['cover1','cover2','cover3','cover4','cover5','cover6']);
export function coverageCases(catalog){
 assert.equal(arguments.length,1);
 const key=name=>name.split('/')[0].split('+').sort().join('+');
 const prior=new Set(tripleCases(catalog).map(row=>key(row.module)));
 assert.equal(prior.size,54);
 const all=familyCases(catalog);
 const faults=new Map();
 for(const r of all)if(r.fault&&!r.duplicate&&!faults.has(r.group))faults.set(r.group,r);
 const rows=[];
 for(const ref of all){
  if(ref.fault||prior.has(key(ref.group)))continue;
  for(const row of [ref,faults.get(ref.group)]){
   assert.ok(row&&!row.duplicate);
   const {group,change:text,sha256,fault}=row;
   const module=group+(fault?'/control-'+fault:'/forward');
   rows.push(Object.freeze({index:rows.length,module,text,sha256}));
  }
 }
 assert.equal(rows.length,1524);
 assert.equal(hash(JSON.stringify(rows)),'5b95807e28a20eba3f68b2db35e6d3892d7afa3cbc86797939cf9d2e7dc6716e');
 return Object.freeze(rows);
}
