// Change only the order and settings blocks in a fixed lab listener.
// t = TCP, h = HTTP, c = client SSL, s = server SSL.
import {fpcontextVectors} from './rc91-fpcontext-vectors.mjs';

function orders(letters){
 if(!letters)return [''];
 return [...letters].flatMap(k=>orders(letters.replace(k,'')).map(rest=>k+rest));
}

export function profileOrders(key){
 if(arguments.length!==1||!['fporder','fptcp','fpone'].includes(key))throw Error('Fixed orders only');
 const shapes=key==='fpone'?['th','thc','ths']:['thcs'];
 const forms=key==='fporder'?['all','http']:key==='fptcp'?['tcp','both']:['all','http','tcp','both'];
 const [node,pool,vip]=fpcontextVectors()[0].commands;
 const [prefix,profiles]=vip.split(' profiles add { ');
 const suffix=profiles.slice(profiles.indexOf(' } source-address-translation'));
 const rows=[];
 for(const shape of shapes)for(const order of orders(shape))for(const form of forms){
  const tokens={
   t:'/Common/tcp'+(['tcp','both'].includes(form)?'':' { context all }'),
   h:'/Common/http'+(['http','both'].includes(form)?'':' { context all }'),
   c:'/Common/clientssl { context clientside }',
   s:'/Common/serverssl { context serverside }'
  };
  const text=prefix+' profiles add { '+[...order].map(k=>tokens[k]).join(' ')+suffix;
  rows.push(Object.freeze({id:order+'-'+form,commands:Object.freeze([node,pool,text])}));
 }
 return Object.freeze(rows);
}

export function fporderVectors(){
 if(arguments.length)throw Error('Fixed orders only');
 return profileOrders('fporder');
}
