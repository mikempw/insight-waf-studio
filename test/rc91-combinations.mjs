// Every input is derived from the digest-pinned, credential-free subset of
// the VE catalog. No configuration, address or fixture name is an MCP input.
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const hash=x=>createHash('sha256').update(x).digest('hex');
// Family, reference example, optional adverse example. Rows are independent
// co-declarations. They do not establish runtime interoperability.
const families=[
 ['ltm',1123,1085],['asm',1078],['apm',1121,1052],['afm',1106,1104],
 ['gtm',1059,1061],['sslo',1122],['cgnat',1110,1109],['pem',1113],
 ['avr',1108,1100],['irules',1090,1091],['tls',1088,1089],['net',1086,1087],
 ['sys',1096],['cm',1093,1094],['auth',1095],['dos',1115],['fps',1114],
 ['url-db',1119,1120]
];
export function combinations(catalog,part){
 assert.ok(['pairs','controls'].includes(part));
 const rows=[];
 function add(module,ids){
  const index=rows.length;
  const text=ids.map(id=>catalog[id].text).join('').replaceAll('/Common/qa_','/Common/rc91_');
  assert.ok(!/['\r\0@]|password|credential|secret|\bvcmp\b/i.test(text));
  rows.push({index,module,text,sha256:hash(text)});
 }
 for(const [i,[a,first,badA]] of families.entries()){
  for(const [j,[b,second,badB]] of families.entries()){
   if(j<=i)continue;
   if(part==='pairs')add(a+'+'+b,[first,second]);
   else if(badA&&(!badB||(i+j)%2))add(a+'+'+b,[badA,second]);
   else if(badB)add(a+'+'+b,[first,badB]);
   // Explicit shared negative control. Missing TLS parent is a third object.
   else add(a+'+'+b+'+missing-tls',[first,second,1089]);
  }
 }
 assert.equal(rows.length,153);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,rows.length);
 const pin=part==='pairs'?'b699521dbdca57b99424fd68ed365795c005f819e409dbc51683f681b1ed0cdc':
  '2afc6e6f0896cdbe6989d8b83f81b86b8b7dce4f65b86ed925db9f8f1a639fa9';
 assert.equal(hash(JSON.stringify(rows)),pin);
 return rows;
}
