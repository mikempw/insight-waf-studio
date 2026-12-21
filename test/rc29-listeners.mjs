// Keep the HTTPS service constant while varying virtual server limits.
export function buildListeners(serviceCases,digest){
 const source=serviceCases.find(c=>c.module==='service/https').text;
 const listenerCases=[];
 const limits=[0,1,65535,65536,2147483647,2147483648,4294967295,4294967296,-1];
 for(const [field,values] of Object.entries({
   'connection-limit':limits,
   'rate-limit':limits,
   'rate-limit-mode':['object','object-source','object-destination','object-source-destination','source','destination','source-destination','invalid'],
   'rate-limit-src-mask':[0,1,24,32,33,64,128,129,255,256,65535,65536,4294967295,4294967296,-1],
   'rate-limit-dst-mask':[0,1,24,32,33,64,128,129,255,256,65535,65536,4294967295,4294967296,-1]
 })){
   for(const value of values){
     const prefix=field.endsWith('-mask')?'rate-limit 100 rate-limit-mode object-source-destination ':field==='rate-limit-mode'?'rate-limit 100 ':'';
     const text=source.replace('ip-protocol tcp','ip-protocol tcp '+prefix+field+' '+value);
     const sha256=digest(text);
     if(text.includes("'")||!text.endsWith('\n')||text===source||listenerCases.some(r=>r.sha256===sha256))throw Error(field);
     listenerCases.push(Object.freeze({module:'listener/'+field+'/'+value,index:0,text,sha256}));
   }
 }
 return {listenerCases:Object.freeze(listenerCases),listenerDigest:digest(JSON.stringify(listenerCases))};
}
