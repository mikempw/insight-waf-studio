import {createHash} from 'node:crypto';
import {extended} from './rc30-ltm-services.mjs';
import {asmMatrix} from './rc30-asm-services.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const rows=[];
const repairs=[];
const prefix=asmMatrix.find(r=>r.module==='asm/active/enabled/disabled/https/quiet').text.split('\n').slice(0,2).join('\n')+'\n';
function add(module,text){
 const index=rows.length,sha256=sha(text);
 if(!text.endsWith('\n')||text.includes("'")||rows.some(r=>r.sha256===sha256||r.module===module))throw Error(module);
 rows.push(Object.freeze({module,index,text,sha256}));
 return index;
}
for(const monitor of ['tcp','https'])for(const side of ['client','server','both'])for(const persistence of ['cookie','source_addr','ssl']){
 const label=[monitor,side,persistence].join('/');
 const input=extended.find(r=>r.module==='extended/'+monitor+'/3/'+side+'/'+persistence).text;
 const text=prefix+input.replace('profiles {','profiles { /Common/websecurity { }')
   .replace('source-address-translation','policies { /Common/qa_enforce { } } source-address-translation');
 const good=add('protected/'+label,text);
 if(label==='https/both/cookie'){
   for(const [id,needle,reason] of [
     ['monitor','monitor /Common/qa_probe','Reference the declared HTTPS monitor.'],
     ['client','/Common/qa_client { context clientside','Attach the declared client SSL profile.'],
     ['server','/Common/qa_server { context serverside','Attach the declared server SSL profile.'],
     ['pool','pool /Common/qa_pool profiles','Restore the application pool reference.'],
     ['asm','asm enable policy /Common/qa_guard','Use the declared security policy in the ASM action.'],
     ['binding','policies { /Common/qa_enforce','Attach the declared LTM enforcement policy.']
   ]){
     const bad=add('protected/'+label+'/missing-'+id,text.replace(needle,needle.replace(/qa_\w+/,'qa_absent')));
     repairs.push(Object.freeze({bad,good,reason}));
   }
 }
}
export const boundMatrix=Object.freeze(rows);
export const controls=Object.freeze(repairs);
export const boundMatrixPin=sha(JSON.stringify(boundMatrix));
