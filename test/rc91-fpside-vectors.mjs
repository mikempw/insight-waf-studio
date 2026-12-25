import {fpcontextVectors} from './rc91-fpcontext-vectors.mjs';

// Hold TCP and HTTP explicit. Vary each stock SSL setting independently,
// then reverse just the two SSL names to distinguish adjacent settings.
export function fpsideVectors(){
 if(arguments.length)throw Error('Fixed TLS contexts only');
 const [node,pool,vip]=fpcontextVectors()[0].commands;
 const start=vip.slice(0,vip.indexOf('/Common/clientssl'));
 const end=vip.slice(vip.indexOf(' } source-address-translation'));
 const shapes={front:' { context clientside }',back:' { context serverside }',all:' { context all }',bare:'',empty:' { }'};
 const rows=[];
 function add(id,tokens){
  rows.push(Object.freeze({id,commands:Object.freeze([node,pool,start+tokens.join(' ')+end])}));
 }
 for(const [form,settings] of Object.entries(shapes)){
  const client='/Common/clientssl'+settings;
  add('client-'+form,[client]);
  add('server-'+form,['/Common/serverssl'+settings]);
  for(const [other,props] of Object.entries(shapes)){
   const server='/Common/serverssl'+props;
   add('cs-'+form+'-'+other,[client,server]);
   add('sc-'+other+'-'+form,[server,client]);
  }
 }
 return Object.freeze(rows);
}
