import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const windows=process.platform==='win32';
const prefix='runtime/temporal-server/',ext=windows?'.exe':'';
export const binaryName=prefix+'temporal-server'+ext;
export const sqlName=prefix+'temporal-sql-tool'+ext;
export const binary=fileURLToPath(new URL('../'+binaryName,import.meta.url));
export const sqlBinary=fileURLToPath(new URL('../'+sqlName,import.meta.url));
export const asset='temporal_1.33.0_'+(windows?'windows_amd64.zip':'linux_amd64.tar.gz');
// Release asset digests from github.com/temporalio/temporal/releases/tag/v1.33.0.
// Pin the extracted server and its matching embedded schema tool independently.
export const archiveHash=windows?'5eb465b263e45678e8406ea76dc67b778b575670d2d27f07695f26d098a13a14':
 '71914205fa84166d34900eba3d7a4f0769051aef30578acfefb5e9a4676e89ff';
export function verifyBinary(){
 if(!['linux','win32'].includes(process.platform)||process.arch!=='x64')throw Error('TEMPORAL_BINARY');
 for(const [file,expected] of [
  [binary,windows?'0de4d9759b9b7be8d4c797a654350c08017833fd6258015797f98bdb70450e1f':
   '1bee42ac9fde6172a55df0c781d612fa07bb6ee74e3e209820fdb4688396ceed'],
  [sqlBinary,windows?'e9af0bd67e0de92251c61696eb2dc24c85d9a00ce1e4d3a15dbd2392a7cc23c0':
   '80c671da33edf483bb22a81561544c93c47f9443ba830a6bf675dcb7e219e37d']
 ]){
  const stat=lstatSync(file);
  if(!stat.isFile()||stat.nlink!==1||createHash('sha256').update(readFileSync(file)).digest('hex')!==expected)
   throw Error('TEMPORAL_BINARY');
 }
}
