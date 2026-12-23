// No device, journal or broker access. Never echo input or exception text.
import {checkPolicyFile} from '../lib/disposition-broker.mjs';
try{
 if(process.argv.length!==2)throw Error();
 const parts=[];
 let size=0;
 for await(const bytes of process.stdin){
  size+=bytes.length;
  if(size>4096)throw Error();
  parts.push(bytes);
 }
 console.log(JSON.stringify(checkPolicyFile(Buffer.concat(parts))));
}catch{
 console.log(JSON.stringify({status:'INVALID_FORMAT',authorityVerified:false,deploymentEnabled:false}));
 process.exitCode=2;
}
