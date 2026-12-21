// Hash the template. The disposable bind value exists only during VE validation.
export function apmControls(cases,digest){
 const original=cases.filter(c=>c.module==='apm');
 const bind=policy=>'apm profile access /Common/qa_ap { access-policy /Common/'+policy+' log-settings { /Common/default-log-setting } }\n';
 const controls=[
   original[4].text.replace(' }',' admin-encrypted-password @EPHEMERAL@ }'),
   'apm policy access-policy /Common/qa_missing { type access-policy }\n'+bind('qa_missing'),
   original[2].text+bind('qa_policy'),
   original[4].text.replace(' }',' admin-encrypted-password @EPHEMERAL@ use-pool disabled }')
 ];
 return [...original,...controls.map((text,i)=>({module:'apm',index:original.length+i,text,sha256:digest(text)}))];
}
