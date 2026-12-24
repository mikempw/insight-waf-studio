// Local controller only. No host selector, paths or secrets in arguments.
import {checkStudioReservation,proposeStudioPolicy} from '../lib/rc91-studio-policy.mjs';
export async function studioStatus(){
 let localPolicy='UNAVAILABLE';
 try{
  if(await checkStudioReservation())localPolicy='VERIFIED_AND_RELEASED';
 }catch(error){
  if(error.code==='STUDIO_CONTROLLER_BUSY')localPolicy='BUSY';
 }
 return {localPolicy,externalWritersFenced:false,rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}
if(import.meta.main)try{
 if(process.argv.length!==3)throw Error();
 if(process.argv[2]==='prepare'){
  if(process.stdout.isTTY)throw Error();
  process.stdout.write(await proposeStudioPolicy());
 }else if(process.argv[2]==='check'){
  const result=await studioStatus();
  console.log(JSON.stringify(result));
  if(result.localPolicy!=='VERIFIED_AND_RELEASED')process.exitCode=1;
 }else throw Error();
}catch{console.error('Studio pair policy refused');process.exitCode=2}
