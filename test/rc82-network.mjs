import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const network=[
 ['domain',['create net route-domain /Common/qa_rd id 82']],
 ['route',[
  'create net vlan /Common/qa_edge interfaces add { 1.1 { untagged } }',
  'create net self /Common/qa_local address 198.51.100.9/24 vlan /Common/qa_edge allow-service none',
  'create net route /Common/qa_route network 203.0.113.0/24 gw 198.51.100.1'
 ]]
];
export const suite82='385dbfd1dc6ce3ada2d7200dd8d530a393fe8007eeef17e8bda7b41196dd46bc';
export function networkCases82(){
 const rows=network.flatMap(([id,lines])=>{
  const commands=lines.slice();
  const undo=commands.map(c=>c.split(' ').slice(0,4).join(' ').replace(/^create /,'delete ')).reverse();
  return [{id,stage:'checkpoint',commands,undo},{id,stage:'checkpoint-cleanup',commands:[...commands,...undo]}];
 });
 assert.equal(createHash('sha256').update(JSON.stringify(rows.map(r=>r.commands))).digest('hex'),suite82);
 return rows;
}
