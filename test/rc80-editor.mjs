// Fixed, credential-free editor cases. No MCP request data enters these commands.
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {ruleBatch} from '../public/change-wizard.mjs';

const node='create ltm node /Common/test address 192.0.2.101';
const pool='create ltm pool /Common/test members add { /Common/node:8080 { } }';
const server='create ltm virtual /Common/test destination /Common/198.51.100.10:443 ip-protocol tcp pool /Common/pool profiles add { /Common/tcp { } }';
const route='modify ltm virtual /Common/test pool /Common/test';
const origin=pool.replace('/test ','/pool ')+' monitor /Common/tcp';
const backend=node.replace('/test ','/node ');
const self='create net self /Common/test address 198.51.100.9/24 vlan /Common/qa_client allow-service none';
const cases=[
 ['create-node',[],node],
 ['create-pool',[backend],pool],
 ['create-virtual',[backend,origin],server],
 ['create-tls',[backend,origin],server.slice(0,-1)+'/Common/clientssl { context clientside } }'],
 ['limit',[node+' connection-limit 20'],'modify ltm node /Common/test connection-limit 50','modify ltm node /Common/test connection-limit 20'],
 ['monitor',[backend,origin.replace('/pool ','/test ')],'modify ltm pool /Common/test monitor /Common/http','modify ltm pool /Common/test monitor /Common/tcp'],
 ['route',[backend,pool,origin,server],route,'modify ltm virtual /Common/test pool /Common/pool'],
 ['vlan-fixed',[],'create net vlan /Common/test tag 106'],
 ['vlan-auto',[],'create net vlan /Common/test'],
 ['self',['create net vlan /Common/qa_client'],self]
];
const remove=line=>'delete '+line.split(' ').slice(1,4).join(' ');
export function editorCases(){
 return cases.flatMap(([id,setup,command,restore])=>{
  assert.equal(ruleBatch(command)[0].command,command);
  const commands=[...setup,command];
  // The generated inverse of setup + edit removes the new objects.
  // In the separate cleanup case restore the edited field before teardown.
  const undo=[...(restore?[]:[remove(command)]),...setup.map(remove).reverse()];
  const result=[{id,stage:'checkpoint',commands,undo}];
  if(id!=='vlan-fixed')result.push({id,stage:'checkpoint-cleanup',commands:commands.concat(restore?[restore]:[],undo)});
  return result;
 });
}
export const editorDigest=()=>createHash('sha256').update(JSON.stringify(editorCases().map(r=>r.commands))).digest('hex');

export const suite80='2184e7f108b75e330824c476cc0562f53c616d264f1dafbfc1273052be0e6901';
export function checkedEditorCases(){
 assert.equal(editorDigest(),suite80);
 return editorCases();
}
