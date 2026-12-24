// Read-only reference for the fixed AFM trials. Match the entire transaction
// before considering its result. Cleanup never proves a forward-only change.
import {aclVectors,aclControlVectors} from './rc91-acl-vectors.mjs';

const binding='d88788428c44b9db45b49438c5a3e7733c9df1bbe39b4128cbeaae49a802c8d2';
const vectors=[...aclVectors(),...aclControlVectors()];
const byId=new Map(vectors.map(({id,commands})=>[id,commands.join('\n')]));
const byText=new Map([...byId].map(([id,text])=>[text,id]));
function diagnostic(detail){
 const position=detail?Number(detail.split(':')[0]):null;
 const reason=detail?detail.split(':')[1]:null;
 // ERROR alone does not identify a missing module or a syntax error.
 const syntaxRefused=position>0&&reason.startsWith('SYNTAX');
 return {detail,position,reason,syntaxRefused};
}
async function sha(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),byte=>byte.toString(16).padStart(2,'0')).join('');
}

export async function pairedAcl(text){
 if(typeof text!=='string'||text.length>32768)return null;
 const change=text.replaceAll('\r\n','\n').replace(/\n$/,'');
 if(!byText.has(change))return null;
 try{
  const {default:data}=await import('./rc91-acl-data.mjs');
  // Work from the same snapshot we hash. The imported JSON is shared.
  const encoded=JSON.stringify(data);
  if(encoded.length>16384||await sha(encoded)!==binding)return null;
  const index=JSON.parse(encoded);
  const {version,build,started,finished,recordedAt,profiles,rows}=index;
  if(index.schema!==1||index.purpose!=='paired-acl-reference'||index.status!=='HOLD'||
    version!=='17.5.1.6'||build!=='0.0.25'||new Date(finished).toISOString()!==recordedAt||
    JSON.stringify(profiles)!=='["asm,ltm","apm,ltm"]'||Object.keys(rows).length!==vectors.length||
    await sha(JSON.stringify(vectors))!==index.vectorDigest||
    index.validationOnly!==true||index.unchanged!==true||
    ['nativeVerified','eligible','deploymentEnabled','rollbackVerified','trafficVerified','reentryAuthorized']
     .some(k=>index[k]!==false))return null;
  const digest=await sha(change);
  if(!Object.hasOwn(rows,digest))return null;
  const [id,count,bucket,code,pair,alternativeId,phase,sequence,detail]=rows[digest];
  if(id!==byText.get(change)||count!==change.split('\n').length||pair.length!==2)return null;
  if(bucket!=='?'||code!==null||alternativeId!==null)return null;
  const observations=pair.map(([bucket,code,detail],i)=>Object.freeze({
   profile:profiles[i],bucket,code,outcome:bucket==='A'?'ACCEPTED':'UNCLASSIFIED',...diagnostic(detail)
  }));
  const profileDisagreement=observations[0].detail!==observations[1].detail;
  if(detail!==(profileDisagreement?null:observations[0].detail))return null;
  const outcome=profileDisagreement?'PROFILE_DISAGREEMENT':'UNCLASSIFIED';
  return Object.freeze({acl:true,id,count,bucket,code,outcome,observations:Object.freeze(observations),
   phase,sequence,profileDisagreement,...diagnostic(detail),transient:phase==='TRANSIENT',alternative:null,alternativeId,
   started,finished,recordedAt,version,build,validationOnly:true,unchanged:true,status:'HOLD',
   nativeVerified:false,eligible:false,rollbackVerified:false,trafficVerified:false,
   reentryAuthorized:false,deploymentEnabled:false});
 }catch{return null}
}
