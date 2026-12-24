// Parent and child persistence dependencies. Derived profiles are distinct
// from built-in profiles, including when their content is similar.
import {persistenceExamples} from './rc91-persistence-examples.mjs';
export function derivedExamples(){
 const out=[],fixed=persistenceExamples();
 const prefix='/Common/stick91_',cookie=prefix+'session',source=prefix+'client',child=prefix+'derived';
 const c=(name=cookie,parent='/Common/cookie')=>'ltm persistence cookie '+name+' { defaults-from '+parent+' }';
 const s=(name=source,parent='/Common/source_addr')=>'ltm persistence source-addr '+name+' { defaults-from '+parent+' }';
 const use=name=>'persist { '+name+' { default yes } }';
 const backup=name=>'fallback-persistence '+name;
 for(const group of ['http','tcp']){
  const template=fixed.find(r=>r.id===group+'-plain').text;
  function add(key,label,profiles,policy,after=false){
   const service=template.replace(' source-address-translation',' '+policy+' source-address-translation');
   const defs=profiles.join('\n')+'\n';
   const text=after?service+defs:defs+service;
   out.push(Object.freeze({id:group+'-'+key,text,group,label}));
  }
  add('custom-cookie','Derived cookie profile',[c()],use(cookie));
  add('custom-source','Derived source address profile',[s()],use(source));
  add('custom-fallback','Derived cookie and source address fallback',[c(),s()],use(cookie)+' '+backup(source));
  add('custom-reverse','Derived source address and cookie fallback',[s(),c()],use(source)+' '+backup(cookie));
  add('same-name','Two profile types with the same name',[c(),s(cookie)],use(cookie));
  add('missing-parent','Unknown cookie parent',[c(child,prefix+'absent')],use(child));
  add('missing-source','Unknown source address parent',[s(child,prefix+'absent')],use(child));
  add('wrong-cookie','Cookie derived from source address',[c(cookie,'/Common/source_addr')],use(cookie));
  add('wrong-source','Source address derived from cookie',[s(source,'/Common/cookie')],use(source));
  add('cookie-chain','Cookie parent and child',[c(),c(child,cookie)],use(child));
  add('source-chain','Source address parent and child',[s(),s(child,source)],use(child));
  add('cookie-parent-last','Cookie child before parent',[c(child,cookie),c()],use(child));
  add('source-parent-last','Source address child before parent',[s(child,source),s()],use(child));
  add('late-cookie','Virtual server before cookie profile',[c()],use(cookie),true);
  add('late-source','Virtual server before source address profile',[s()],use(source),true);
  add('same-type','Two cookie profiles with one default',[c()],use(cookie).replace(' } }',' } /Common/cookie { default no } }'));
  add('same-kind','Two source address profiles with one default',[s()],use(source).replace(' } }',' } /Common/source_addr { default no } }'));
  add('same-kind-fallback','Source address fallback of the same type',[s()],use(source)+' '+backup('/Common/source_addr'));
 }
 return Object.freeze(out);
}
