import {createHash} from 'node:crypto';
import {buildAccess} from './rc29-access.mjs';
import {repairCases} from './ltm-repairs.mjs';

// Empty APM policy and no-op hooks exercise configuration binding only.
const sha=text=>createHash('sha256').update(text).digest('hex');
const seed=buildAccess(repairCases,sha).cases.find(r=>r.module==='apm/complete/tls/cookie').text;
const rows=[];
for(const tls of ['default','dedicated']){
 const profile=tls==='default'?'':'ltm profile server-ssl /Common/qa_apm_tls { defaults-from /Common/serverssl }\n';
 for(const hook of ['CLIENT_ACCEPTED','HTTP_REQUEST']){
  const rule='ltm rule /Common/qa_hook {\n    when '+hook+' { return }\n}\n';
  for(const source of ['192.0.2.0/24','192.0.2.128/25']){
   for(const persist of ['cookie','source_addr']){
    const text=profile+rule+seed
      .replace('/Common/serverssl { context serverside }',profile?'/Common/qa_apm_tls { context serverside }':'/Common/serverssl { context serverside }')
      .replace('ip-protocol tcp ','ip-protocol tcp source '+source+' rules { /Common/qa_hook } ')
      .replace('/Common/cookie','/Common/'+persist);
    const module=['apm38',tls,hook,source.split('/')[1],persist].join('/');
    const sha256=sha(text);
    if(text.includes("'")||!text.endsWith('\n')||rows.some(r=>r.sha256===sha256))throw Error(module);
    rows.push(Object.freeze({module,index:rows.length,text,sha256}));
   }
  }
 }
}
export const apm38=Object.freeze(rows);
export const apm38Pin=sha(JSON.stringify(apm38));
