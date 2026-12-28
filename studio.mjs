// The portable distribution starts the connected application on loopback.
// A local admin signs in before Studio will read or create an enrollment.
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {accessSync,constants} from 'node:fs';
import {controllerDir,privatePaths,writePrivate,present} from './lib/controller-store.mjs';
import {sshPath} from './lib/plan-runtime.mjs';
import {planQualification} from './lib/plan-qualification.mjs';

process.chdir(fileURLToPath(new URL('.',import.meta.url)));
if(!planQualification())throw Error('The native verifier or deployment package is missing or changed.');
accessSync(sshPath,constants.X_OK);
process.umask(0o077);
privatePaths(controllerDir,[],!present(controllerDir));
const token=join(controllerDir,'operator.token');
if(!present(token))writePrivate(token,randomBytes(32).toString('hex'));
privatePaths(controllerDir,['operator.token']);
Object.assign(process.env,{
 PORT:process.env.PORT||'8090',BIND:'127.0.0.1',STUDIO_LIVE_PLANS:'yes',
 TOKEN_FILE:token,STUDIO_DATA:join(controllerDir,'data')
});
console.log('Sign in with the local Studio token from '+token);
await import('./server.mjs');
const {startDelivery,stopDelivery}=await import('./delivery/controller.mjs');
const starting=startDelivery();
let stopping=false;
async function stop(){
 if(stopping)return;
 stopping=true;
 const timeout=setTimeout(()=>process.exit(1),30000);
 try{await Promise.all([starting,stopDelivery()]);clearTimeout(timeout);process.exit(0)}
 catch{process.exit(1)}
}
process.once('SIGINT',stop);
process.once('SIGTERM',stop);
