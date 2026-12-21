// Pair each previously tested plain listener with the same published ASM policy.
export function buildAssociations(plain,digest){
 const policy='asm policy /Common/qa_waf { active blocking-mode enabled policy-builder disabled encoding utf-8 }\n'+
  'ltm policy /Common/qa_bind { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/qa_waf } } } } strategy /Common/first-match }\n';
 const cases=plain.cases.map(c=>{
   const text=policy+c.text.replace('profiles { /Common/tcp','profiles { /Common/websecurity { } /Common/tcp')
     .replace('source-address-translation','policies { /Common/qa_bind { } } source-address-translation');
   if(text.includes("'")||!text.includes('/Common/websecurity { }')||!text.includes('policies { /Common/qa_bind { } }'))throw Error(c.module);
   return Object.freeze({module:c.module.replace('plain/','bound/'),index:0,text,sha256:digest(text)});
 });
 if(new Set(cases.map(c=>c.sha256)).size!==48)throw Error('Unexpected association coverage');
 return {cases:Object.freeze(cases),digest:digest(JSON.stringify(cases))};
}
