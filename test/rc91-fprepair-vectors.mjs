import {faststackVectors} from './rc91-faststack-vectors.mjs';

// Only the complete submitted batch receives a native verdict. A successful
// reset or teardown does not certify its intermediate listener in isolation.
export function fprepairVectors(){
 if(arguments.length)throw Error('Fixed profile repairs only');
 const rows=[];
 const add=(id,commands)=>rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
 const original=faststackVectors().find(v=>v.id==='bridge-fp-tcp-htwo').commands;
 const listener=original.at(-1);
 const profiles=/ profiles add (\{ .* \}) source-address-translation /.exec(listener)[1];
 const replace=body=>'modify ltm virtual /Common/qa_fp_vip profiles replace-all-with '+body;
 const create=body=>[...original.slice(0,-1),listener.replace(profiles,body)];
 const cleanup=['virtual /Common/qa_fp_vip','pool /Common/qa_fp_pool','node /Common/qa_fp_node',
  'profile client-ssl /Common/qa_fp_client'].map(v=>'delete ltm '+v);
 const withoutHtwo=profiles.replace('/Common/http2 { context clientside } ','');
 add('standard',[...original]);
 add('replace',[...original,replace(withoutHtwo)]);
 add('reset',[...original,replace(withoutHtwo),replace(profiles)]);
 add('cleanup',[...original,...cleanup]);
 for(const [key,body] of [
  ['missing',profiles.replace('/Common/qa_fp_client','/Common/qa_fp_missing')],
  ['side',profiles.replace('client { context clientside','client { context serverside')],
  ['notls',profiles.replace('/Common/qa_fp_client { context clientside } ','')],
  ['nohttp',profiles.replace('/Common/http { context all } ','')],
  ['transport',profiles.replace('/Common/tcp { }','/Common/udp { }')],
  ['overlap',profiles.replace('/Common/tcp { }','/Common/tcp { } /Common/fastL4 { }')]
 ]){
  add(key+'-alone',create(body));
  add(key+'-repair',[...create(body),replace(profiles)]);
  add(key+'-reset',[...original,replace(body),replace(profiles)]);
  add(key+'-cleanup',[...create(body),...cleanup]);
 }
 return Object.freeze(rows);
}
