import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const additions=[
 ['vlan-mtu',['create net vlan /Common/qa_vlan mtu 1500']],
 ['certificate',['create ltm profile client-ssl /Common/qa_ssl_file defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key']],
 ['tls-attach',[
  'create ltm node /Common/node address 192.0.2.101',
  'create ltm pool /Common/pool members add { /Common/node:8080 { } } monitor /Common/tcp',
  'create ltm virtual /Common/test destination /Common/198.51.100.10:443 ip-protocol tcp pool /Common/pool profiles add { /Common/tcp { } }',
  'modify ltm virtual /Common/test profiles add { /Common/clientssl { context clientside } }'
 ]]
];
export const additionSuite82='fb3ffaa2204d74b6939d93ed07ce67422b91d8603d251e440c743220db7f7ed5';
export function additionCases82(){
 const rows=additions.flatMap(([id,lines])=>{
  const commands=lines.slice();
  const undo=commands.filter(c=>c.startsWith('create ')).map(c=>c.split(' ').slice(0,c.startsWith('create ltm profile ')?5:4).join(' ').replace(/^create /,'delete ')).reverse();
  return [{id,stage:'checkpoint',commands,undo},{id,stage:'checkpoint-cleanup',commands:[...commands,...(id==='tls-attach'?['modify ltm virtual /Common/test profiles replace-all-with { /Common/tcp { } }']:[]),...undo]}];
 });
 assert.equal(createHash('sha256').update(JSON.stringify(rows.map(r=>r.commands))).digest('hex'),additionSuite82);
 return rows;
}
