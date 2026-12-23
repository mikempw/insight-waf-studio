import assert from 'node:assert/strict';
import {services} from './rc63-services.mjs';
import {dualUndo} from './rc29-network.mjs';
import {undo} from './rc49-service.mjs';

// Construct the edited state independently. Never send the forward modify.
export function inverses(){
 return services().filter(row=>row.stage==='setup').flatMap(({id,commands})=>{
  const post=commands.slice();
  assert.match(post[6],/qa_backend_b:8443 \{ priority-group 5 \}/);
  post[6]=post[6].replace('priority-group 5 ','priority-group 15 ');
  return ['post','restore'].flatMap(stage=>{
   const batch=stage==='post'?post:post.concat(undo);
   return [{id,stage,commands:batch},{id,stage:stage+'-cleanup',commands:batch.concat(dualUndo)}];
  });
 });
}
