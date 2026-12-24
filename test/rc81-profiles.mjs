import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';

// Only these fixed batches may reach the lab. No supplied TMSH or key material.
const fixtures=[
 ['client',[
  'create ltm profile client-ssl /Common/qa_tls defaults-from /Common/clientssl'
 ]],
 ['server',[
  'create ltm profile server-ssl /Common/qa_tls defaults-from /Common/serverssl'
 ]],
 ['interface',[
  'create net vlan /Common/qa_edge interfaces add { 1.1 { untagged } }'
 ]],
 ['listener',[
  'create ltm profile client-ssl /Common/qa_tls defaults-from /Common/clientssl',
  'create ltm node /Common/node address 192.0.2.101',
  'create ltm pool /Common/pool members add { /Common/node:8080 { } } monitor /Common/tcp',
  'create ltm virtual /Common/test destination /Common/198.51.100.10:443 ip-protocol tcp pool /Common/pool profiles add { /Common/tcp { } /Common/qa_tls { context clientside } }'
 ]],
 ['self',[
  'create net vlan /Common/qa_edge interfaces add { 1.1 { untagged } }',
  'create net self /Common/test address 198.51.100.9/24 vlan /Common/qa_edge allow-service none'
 ]]
];
export const suite81='2b098c6c55f08ffb95aff55585ad661cc42f98ef6f729aa0656be6848d5f1540';
export function profileCases(){
 const rows=fixtures.flatMap(([id,batch])=>{
  const commands=batch.slice();
  const undo=commands.map(c=>c.split(' ').slice(0,c.startsWith('create ltm profile ')?5:4).join(' ').replace(/^create /,'delete ')).reverse();
  return [{id,stage:'checkpoint',commands,undo},{id,stage:'checkpoint-cleanup',commands:[...commands,...undo]}];
 });
 const digest=createHash('sha256').update(JSON.stringify(rows.map(r=>r.commands))).digest('hex');
 assert.equal(digest,suite81);
 return rows;
}
