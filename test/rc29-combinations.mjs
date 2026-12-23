// Fixed cartesian products. Each merge uses a fresh, independently hashed body.
export function buildCombinations(serviceCases,digest){
 const base=serviceCases.find(c=>c.module==='service/https').text;
 const rows=[];
 for(const persist of ['cookie','source_addr','ssl','none']){
  for(const http of [true,false]){
   for(const tls of [true,false]){
    for(const monitor of ['tcp','http','https']){
     const name='/Common/qa_probe';
     const definition='ltm monitor '+monitor+' '+name+' { defaults-from /Common/'+monitor+' interval 7 timeout 22 }\n';
     let text=definition+base.replace('monitor /Common/https','monitor '+name);
     if(!http)text=text.replace('/Common/http { } ','');
     if(!tls)text=text.replace('/Common/clientssl { context clientside } ','');
     if(persist==='none')text=text.replace('persist { /Common/cookie { default yes } } ','');
     else text=text.replace('/Common/cookie','/Common/'+persist);
     const module=['plain',persist,http?'http':'nohttp',tls?'tls':'notls',monitor].join('/');
     const sha256=digest(text);
     if(text.includes("'")||!text.endsWith('\n')||rows.some(r=>r.sha256===sha256))throw Error(module);
     rows.push(Object.freeze({module,index:0,text,sha256}));
    }
   }
  }
 }
 return {cases:Object.freeze(rows),digest:digest(JSON.stringify(rows))};
}
