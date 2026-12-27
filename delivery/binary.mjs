import {createHash} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const windows=process.platform==='win32';
export const binaryName='runtime/temporal/temporal'+(windows?'.exe':'');
export const binary=fileURLToPath(new URL('../'+binaryName,import.meta.url));
export const asset='temporal_cli_1.11.0_'+(windows?'windows':'linux')+'_amd64.tar.gz';
export const archiveHash=windows?'f24cc086594d0527a12eba3d35081996ba592e73c16b2021fb3687f893e8edbe':
 'aa4f18975ef08c367052549568e06f94038a6c3755c4581fa1556f5eb62fa24f';
export function verifyBinary(){
 if(!['linux','win32'].includes(process.platform)||process.arch!=='x64'||!lstatSync(binary).isFile()||
   createHash('sha256').update(readFileSync(binary)).digest('hex')!==(windows?
    'C1EE96E228F0F742ECB98B02739037294BF83AD0E92062EA8ED990EED4A2F012'.toLowerCase():
    '0b7d64209a7783f271bddabfb2065bd6022c7137edbd7b0d9acab5f023509c7b'))throw Error('TEMPORAL_BINARY');
}
