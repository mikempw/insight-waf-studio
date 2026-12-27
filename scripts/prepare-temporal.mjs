// Build time only. Never download executable code when Studio starts.
import {asset,archiveHash,binary,verifyBinary} from '../delivery/binary.mjs';
import {createHash} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,existsSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {execFileSync} from 'node:child_process';
const dest=dirname(binary),source=join(dest,asset);
mkdirSync(dest,{recursive:true});
if(!existsSync(source)){
 const response=await fetch('https://github.com/temporalio/cli/releases/download/v1.11.0/'+asset,{signal:AbortSignal.timeout(180000)});
 if(!response.ok)throw Error('Temporal CLI download failed');
 writeFileSync(source,new Uint8Array(await response.arrayBuffer()),{flag:'wx'});
}
if(createHash('sha256').update(readFileSync(source)).digest('hex')!==archiveHash)throw Error('Unexpected Temporal archive');
execFileSync('tar',['-xf',source,'-C',dest,'LICENSE',process.platform==='win32'?'temporal.exe':'temporal']);
verifyBinary();
console.log('Verified Temporal CLI 1.11.0 for '+process.platform);
