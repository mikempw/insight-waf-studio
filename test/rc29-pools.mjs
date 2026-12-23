// Exercise activation, ramp-up and connection disposition on the same two-tier pool.
export function buildPools(serviceCases,digest){
 const source=serviceCases.find(c=>c.module==='service/https').text
   .replace('qa_a:8443 {','qa_a:8443 { priority-group 10')
   .replace('qa_b:8443 {','qa_b:8443 { priority-group 5');
 const poolCases=[];
 const values=[0,1,2,3,255,256,65535,65536,2147483647,2147483648,4294967295,4294967296,-1];
 for(const field of ['min-active-members','slow-ramp-time','reselect-tries','service-down-action']){
   for(const value of field==='service-down-action'?['none','reset','drop','reselect','invalid']:values){
     const text=source.replace('monitor /Common/https',field+' '+value+' monitor /Common/https');
     const sha256=digest(text);
     if(text.includes("'")||!text.endsWith('\n')||!text.includes('priority-group 5')||
        !text.includes('priority-group 10')||text===source||poolCases.some(r=>r.sha256===sha256))throw Error(field);
     poolCases.push(Object.freeze({module:'pool/'+field+'/'+value,index:0,text,sha256}));
   }
 }
 return {poolCases:Object.freeze(poolCases),poolDigest:digest(JSON.stringify(poolCases))};
}
