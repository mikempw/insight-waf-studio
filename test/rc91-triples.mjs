// Fixed RC.91 verify-merge fixtures. These co-declarations exercise the parser
// and dependencies only. Never submit them as live configuration changes.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';

const hash=x=>createHash('sha256').update(x).digest('hex');
// The same catalog IDs as rc91-combinations.mjs. A missing third entry
// means no intrinsic adverse example was approved for that family.
const groups=[
 [['asm',1078],['ltm',1123,1085],['sslo',1122],['apm',1121,1052],['afm',1106,1104],['gtm',1059,1061]],
 [['pem',1113],['cgnat',1110,1109],['sys',1096],['avr',1108,1100],['irules',1090,1091],['tls',1088,1089]],
 [['net',1086,1087],['auth',1095],['cm',1093,1094],['dos',1115],['url-db',1119,1120],['fps',1114]]
];

// Every family needs at least nine triples to meet its 17 neighbors.
// 18 * 9 / 3 = 54 is attainable. A Latin square covers all cross-group
// edges once. The six triples per group cover its 15 internal edges and
// repeat only the three disjoint pairs (0,1), (2,3) and (4,5).
function* triples(){
 const [a,b,c]=groups;
 for(let i=0;i<6;i++)for(let j=0;j<6;j++)yield [a[i],b[j],c[(i+j)%6]];
 for(const group of groups)for(const i of [0,2,4]){
  for(const offset of [2,3])yield [group[i],group[i+1],group[(i+offset)%6]];
 }
}

export function tripleCases(catalog){
 assert.equal(arguments.length,1);
 const rows=[],uses=new Map();
 function add(module,ids){
  const text=ids.map(id=>catalog[id].text).join('').replaceAll('/Common/qa_','/Common/rc91_');
  assert.ok(text.length<2048&&text.endsWith('\n')&&
   !/['"\r\0@]|password|credential|secret|admin-dn|\b(?:vcmp|ilx)\b/i.test(text));
  rows.push(Object.freeze({index:rows.length,module,text,sha256:hash(text)}));
 }
 for(const group of triples()){
  const names=group.map(([name])=>name);
  const label=names.join('+');
  // The iRules fault declares a virtual with the same name as the LTM
  // example. Never turn a missing iRule check into a duplicate virtual.
  // The group layout always allows one intrinsic fault. No shared
  // missing-TLS parent is added as an unrelated fourth family.
  const candidates=group.filter(([family,,bad])=>bad&&!(family==='irules'&&names.includes('ltm')));
  const times=([,,id])=>uses.get(id)??0;
  const fault=candidates.sort((a,b)=>times(a)-times(b))[0];
  assert.ok(fault);
  uses.set(fault[2],times(fault)+1);
  add(label+'/forward',group.map(row=>row[1]));
  add(label+'/control-'+fault[0]+'-'+fault[2],group.map(row=>row===fault?row[2]:row[1]));
 }
 assert.equal(uses.size,11);
 assert.equal(rows.length,108);
 assert.equal(new Set(rows.map(r=>r.sha256)).size,rows.length);
 assert.equal(hash(JSON.stringify(rows)),'cc0ac65a20cb60f363d6bbdb5b10c8a61b8d4a01c80d9fd439a2a7150595c7d6');
 return rows;
}
