// No baselines, proposal text, credentials, host addresses or exports in this report.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {pairedHistory} from '../public/rc88-paired.mjs';
import snapshot from '../public/rc88-paired-data.mjs';
import {inputs} from '../test/rc88-cross-trial.mjs';

const fmt=s=>s.replaceAll('|','&#124;').replaceAll('\n',' ');
function next(e){
 if(e.service)return 'Compare '+e.service.before.trim()+' → '+e.service.after.trim()+'.';
 if(e.template)return 'Keep on hold until the original binding and credential recovery can be verified.';
 if(e.setting){
  if(!e.setting.prior)return 'Block first use. The lab observed residual configuration.';
  if(e.setting.kind==='sslo')return 'Omit only when nominal provisioning is already confirmed.';
  return 'Verify explicit prior values and replay the generated inverse.';
 }
 return 'Check the '+e.module.family+' control on a separately provisioned model.';
}
export async function ledger(){
 const lines=['# RC.88 paired offline review results','',
  'Recorded '+new Date(snapshot.finished).toISOString()+' on TMOS '+snapshot.version+' build '+snapshot.build+'.',
  '','Each VE evaluated the same 100 declarations in validation-only mode. The 73 review rows below represent 67 distinct inputs. The rest of the suite consists of alternatives and positive or negative controls.',
  '','Each result shows the appliance response followed by the strict offline status on the indicated synthetic profile. **Bold** marks a matching module profile. A different profile cannot demonstrate behavior under the original provisioning. The three LDAP rows share a template and used temporary values.',
  '','A strict pass covers modeled rollback only. A review keeps the original change blocked. Service alternatives intentionally change behavior. Controls on another profile cannot approve the original.',''];
 const suite=inputs();
 const groups=Object.groupBy(await reviewOptions(),r=>r.group);
 for(const name of ['Service changes','Module dependencies','Current settings','Directory credentials']){
  lines.push('## '+name+' ('+groups[name].length+')','','| Source | Original profile | ASM + LTM | APM + LTM | Offline action |',
   '| --- | --- | --- | --- | --- |');
  for(const e of groups[name]){
   const i=suite.findIndex(x=>x.sha256===e.hash);
   assert.ok(i>=0);
   const records=pairedHistory(e.hash,e.row);
   const results=records.results.map(r=>{
    const text=r.native+(r.codes.length?' '+r.codes.join(','):'')+' / '+r.strict;
    return r.originalProfile?'**'+text+'**':text;
   });
   lines.push('| '+[e.source,e.profile,...results,next(e)].map(fmt).join(' | ')+' |');
  }
  lines.push('');
 }
 return lines.join('\n');
}
if(import.meta.main){
 const file=new URL('../RC88-REVIEW-RESULTS.md',import.meta.url),text=await ledger();
 if(process.argv[2]==='--write')writeFileSync(file,text);
 else assert.equal(readFileSync(file,'utf8').replaceAll('\r\n','\n'),text);
}
