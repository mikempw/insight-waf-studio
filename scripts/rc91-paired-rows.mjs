// Bound the exact ordered command stream, with independent outcomes even
// when both devices reject for different reasons.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
function observation([label,status,detail],id){
 assert.equal(label,id);
 switch(status){
  case 'ACCEPTED':assert.equal(detail,null);return ['A',null,null];
  case 'MCPD_REJECTED':assert.match(detail,/^01[0-9a-f]{6}:3$/);return ['R',detail,null];
  case 'UNCLASSIFIED':return ['?',null,detail];
  case 'INCONCLUSIVE':assert.equal(detail,null);return ['?',null,null];
  default:throw Error('Unrecognized HTTP validation outcome');
 }
}

export function pairedRows(vectors,reports){
 assert.equal(reports.length,2);
 for(const report of reports)assert.equal(report.length,vectors.length);
 const rows={};
 for(const [i,{id,commands}] of vectors.entries()){
  const key=createHash('sha256').update(commands.join('\n')).digest('hex');
  assert.ok(!Object.hasOwn(rows,key));
  const pair=reports.map(report=>observation(report[i],id));
  // Preserve each code without assigning either one to the other VE.
  const bucket=pair[0][0]===pair[1][0]?pair[0][0]:'?';
  const code=pair[0][1]===pair[1][1]?pair[0][1]:null;
  const detail=pair[0][2]===pair[1][2]?pair[0][2]:null;
  const phase=commands.some(line=>line.startsWith('delete '))?'TRANSIENT':'FORWARD';
  rows[key]=[id,commands.length,bucket,code,pair,null,phase,id.toUpperCase(),detail];
 }
 return rows;
}
