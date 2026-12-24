// Fixed synthetic merge inputs only. No caller or qualification-report data
// can supply command text. The final 32 inputs need fresh ASM/LTM evidence:
// their older observations were made with GTM provisioned as well.
import {createHash} from 'node:crypto';
import {serviceCases,webCases} from './ltm-service.mjs';
import {poolCases,listenerCases} from './rc29-service.mjs';
import operational from './rc31-operational.json' with {type:'json'};
import web from './ltm-web.json' with {type:'json'};
import asm from './rc30-asm-services.json' with {type:'json'};
import {asmMatrix} from './rc30-asm-services.mjs';

export const count86=69;
export const pin86='00432cb6da8f1456f3e511e081f7bba3337bea4991509a7ac43e7fee3a462d91';
const sha=text=>createHash('sha256').update(text).digest('hex');

function fixture(record,ordinal,input){
 const row=record.rows[ordinal];
 const modules=record===asm?['asm','gtm','ltm']:['asm','ltm'];
 if(record.version!=='17.5.1.6'||record.build!=='0.0.25'||record.result!=='OBSERVED'||
    JSON.stringify(record.provisioned)!==JSON.stringify(modules)||
    record.mode!=='verify-merge'||record.unchanged!==true||record.proposalVerified!==false||
    row.status!=='ACCEPTED'||row.exit!==0||!Array.isArray(row.codes)||row.codes.length!==0||
    row.sha256!==input?.sha256||row.module!==input.module||row.index!==input.index)
   throw Error('RC86 source evidence mismatch');
 return input;
}

export function cases86(){
 if(arguments.length)throw Error('RC86 accepts no external fixture inputs');
 const byDigest=new Map([...serviceCases,...poolCases,...listenerCases].map(r=>[r.sha256,r]));
 const original=operational.rows.map((r,i)=>fixture(operational,i,byDigest.get(r.sha256)));
 const fresh=asmMatrix.filter(r=>!r.module.includes('/missing-')&&!r.module.endsWith('/declaration'));
 const rows=[
  ...original,...[0,3,42].map(i=>fixture(web,i,webCases[i])),
  ...fresh.map(r=>({...fixture(asm,r.index,r),module:'context86/'+r.module}))
 ].map(({module,text,sha256},index)=>{
   if(!text.endsWith('\n')||/['\r\0]|@EPHEMERAL@/.test(text)||sha(text)!==sha256)
     throw Error('Unsafe or altered RC86 fixture');
   return Object.freeze({module,index,text,sha256});
 });
 if(rows.length!==count86||sha(JSON.stringify(rows))!==pin86)
   throw Error('RC86 fixture membership or order changed');
 return Object.freeze(rows);
}
