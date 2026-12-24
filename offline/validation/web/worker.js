// RC.88 Rust prediction worker. Embed with scripts/rc88-native-build.mjs.
const engine=WebAssembly.instantiate(Uint8Array.from(atob("WASM_PAYLOAD"),c=>c.charCodeAt(0)),{}).then(m=>m.instance.exports);
onmessage=async({data})=>{
 try{
  const {base,change,target}=data;
  if(typeof base!=='string'||typeof change!=='string'||target!=='17.5.1.6')throw Error();
  const e=await engine,enc=new TextEncoder(),a=enc.encode(base),b=enc.encode(change);
  if(Math.max(a.length,b.length)>33554432)throw Error();
  const n=a.length+b.length,ptr=e.input_buffer(n);
  if(!ptr)throw Error();
  const bytes=new Uint8Array(e.memory.buffer,ptr,n);
  bytes.set(a);bytes.set(b,a.length);
  const length=e.predict_merge(a.length);
  if(!length||length>33554432)throw Error();
  postMessage(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(
   new Uint8Array(e.memory.buffer,e.output_buffer(),length))));
 }catch{postMessage(null)}
};
