// Empty synthetic policies exercise profile binding only. No user identities.
export function buildAccess(repairs,digest){
 const seed=repairs.find(c=>c.text.includes('apm profile access /Common/qa_access')).text;
 const cases=[];
 for(const variant of ['complete','absent-policy','missing-log','absent-log','missing-profile','missing-http']){
  for(const tls of [true,false]){
   for(const cookie of [true,false]){
    let text=seed;
    if(!tls)text=text.replace('/Common/clientssl { context clientside } ','');
    if(!cookie)text=text.replace('persist { /Common/cookie { default yes } } ','');
    if(variant==='absent-policy')text=text.slice(text.indexOf('\n')+1);
    if(variant==='missing-log')text=text.replace('/Common/default-log-setting','/Common/qa_unknown');
    if(variant==='absent-log')text=text.replace('log-settings { /Common/default-log-setting } ','');
    if(variant==='missing-profile')text=text.replace('/Common/qa_access { }','/Common/qa_absent { }');
    if(variant==='missing-http')text=text.replace('/Common/http { } ','');
    const module=['apm',variant,tls?'tls':'no-tls',cookie?'cookie':'no-cookie'].join('/');
    const sha256=digest(text);
    if(text.includes("'")||!text.endsWith('\n')||cases.some(c=>c.sha256===sha256))throw Error(module);
    cases.push(Object.freeze({module,index:0,text,sha256}));
   }
  }
 }
 return {cases:Object.freeze(cases),digest:digest(JSON.stringify(cases))};
}
