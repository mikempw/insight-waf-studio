// Compare configuration declarations only. Never ingest a cookie header or value.
import {cookieprofileExamples} from './rc91-cookieprofile-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const rows=cookieprofileExamples();
const profiles=['asm,ltm','apm,ltm'];
const byId=new Map(rows.map(r=>[r.id,r]));
const byText=new Map(rows.map(r=>[r.text,r]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});

export function cookieOptions(group){
 return rows.filter(row=>row.group===group);
}
export function cookieDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Select a cookie profile and a modeled inventory.');
 const request=Object.freeze({source:'192.0.2.17',destination:'198.51.100.99',protocol:'tcp',
  port:row.group==='https'?443:80,hostname:'shop.example.invalid',uri:'/shop'});
 return Object.freeze({...row,profile,base:modeledBaseline(profile),request,deploymentEnabled:false});
}
export function cookieForInputs(base,text,profile){
 const row=byText.get(text);
 return row&&profiles.includes(profile)&&base===modeledBaseline(profile)?cookieDraft(row.id,profile):null;
}

// Only serviceComparison can authorize a displayed alternative. It binds both
// texts and inventories to exact paired validation results.
export function cookiePair(text){
 const row=byText.get(text);
 if(!row)return null;
 const key=row.id.slice(row.group.length+1);
 let method='insert';
 let advice={
  missing:'Use the built-in cookie parent. Review any settings expected from the missing profile.',
  wrong:'Derive the cookie profile from /Common/cookie to keep its persistence type.',
  detached:'Attach the declared stick91_browser profile to the virtual server.',
  nohttp:'Restore the HTTP profile so the virtual server can process cookies.',
  unknown:'Compare insert, which asks the BIG-IP to add a response cookie. Check whether the application instead supplies an existing cookie for rewriting.',
  repeat:'Choose one method. This example keeps insert and removes passive, changing who supplies the cookie.',
  badsecure:'Remove the unsupported Secure setting. Inspect the inherited value and TLS termination before using this profile.',
  badhttp:'Remove the unsupported HttpOnly setting. Check its inherited value against the application requirements.',
  badmirror:'Remove the unsupported mirror setting. Check the intended mirroring behavior separately.'
 }[key];
 if(key==='badmirror')method='hash';
 if(/^hash-(offset|length)-(-1|65536|4294967296)$/.test(key)){
  method='hash';
  advice='Compare the hash method without the explicit offset or length. Confirm which part of the cookie should be used.';
 }
 if(/^(insert|rewrite|passive)-mirror$/.test(key)){
  method=key.split('-')[0];
  advice='Remove the explicit mirror setting and check failover requirements separately. The hash method accepts mirroring but changes cookie handling.';
 }
 if(/^(hash|passive)-(implicit|none)$/.test(key)){
  method=key.split('-')[0];
  advice='Use an explicit cookie name. Replace ShopRoute with the name expected by the application.';
 }
 const alternative=byId.get(row.group+'-'+method);
 return advice&&alternative&&text!==alternative.text?[advice,alternative.text]:null;
}

const clearWarning='A browser normally withholds Secure cookies over clear HTTP. Confirm where TLS terminates.';
export function cookieGuide(text){
 const row=byText.get(text),guide=el('div');
 if(!row)return guide;
 guide.id='vCookieGuide';
 guide.append(el('p','Check the profile, then trace a request to compare a first visit with a returning client. No cookie value is collected.'));
 if(row.group==='https')guide.append(el('p','The client SSL profile represents TLS termination. No handshake is tested.'));
 else if(text.includes(' secure enabled ')){
  const warning=el('p',clearWarning);warning.className='siteWarning';guide.append(warning);
 }
 if(row.id.endsWith('-fallback'))guide.append(el('p','A source address profile is listed as fallback. Its use depends on runtime conditions.'));
 return guide;
}

const actions={
 insert:['INSERT','The profile is configured to insert a persistence cookie into the response.',
  'A client could send the stored cookie with a later request.'],
 rewrite:['REWRITE','Rewriting depends on the origin sending a matching cookie in its response.',
  'A client could return the rewritten cookie if it received and stored one.'],
 passive:['READ','Passive persistence relies on the application to supply a cookie.',
  'The profile can read a matching cookie if the request includes one.'],
 hash:['HASH','Without a matching cookie the request provides no cookie key to hash.',
  'The configured hash uses a matching request cookie when present.']
};
const nullable=['profile','method','action','cookie_name','hash_offset','hash_length','mirror','secure','httponly','client_ssl'];
const flags=['native_verified','traffic_verified','persistence_verified','cookie_verified'];

export function cookieSettings(trace){
 const c=trace?.cookie_persistence;
 if(c===undefined)return null;
 if(!c||flags.some(key=>c[key]!==false)||typeof c.reason!=='string'||!c.reason||
    Object.keys(c).some(key=>!['status','reason',...flags,...nullable].includes(key)))throw Error();
 if(c.status==='UNRESOLVED'){
  if(nullable.some(key=>c[key]!==null))throw Error();
  return c;
 }
 if(c.status!=='CONFIGURED'||!Object.hasOwn(actions,c.method)||c.action!==actions[c.method][0]||
   typeof c.profile!=='string'||c.profile.length>=512||!/^\/(?:[a-z0-9_.:%-]+\/)+[a-z0-9_.:%-]+$/i.test(c.profile)||
   c.profile.split('/').some(part=>part==='..'||part==='.')||
   !Array.isArray(trace.persistence)||trace.persistence.length!==1||trace.persistence[0]!==c.profile||
   trace.default_persistence!==c.profile||![null,'/Common/source_addr'].includes(trace.fallback_persistence)||
   !Array.isArray(trace.profiles)||!trace.profiles.includes('/Common/http')||!trace.profiles.includes('/Common/tcp')||
   trace.profiles.length!==(c.client_ssl?3:2)||
   c.client_ssl!==trace.profiles.includes('/Common/clientssl')||
   (c.method!=='insert'&&c.cookie_name===null)||c.cookie_name==='none'||
   (c.method!=='hash'&&(c.hash_length!==null||c.hash_offset!==null||c.mirror===true))||
   ['secure','httponly','mirror'].some(key=>c[key]!==null&&typeof c[key]!=='boolean')||
   [c.hash_offset,c.hash_length].some(n=>n!==null&&(!Number.isInteger(n)||n<0||n>65535))||
   (c.cookie_name!==null&&(typeof c.cookie_name!=='string'||!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$/.test(c.cookie_name))))throw Error();
 return c;
}

export function cookiePanel(trace){
 const c=cookieSettings(trace);
 if(!c)return null;
 const box=el('div');
 box.className='flowCookie';
 if(c.status==='UNRESOLVED'){
  box.append(el('strong','Cookie behavior unresolved'),el('p',c.reason));
 }else{
  const [,first,later]=actions[c.method];
  box.append(el('strong','Cookie method · '+c.method),el('p',c.profile+(c.cookie_name?' · Name '+c.cookie_name:' · Name unspecified')));
  const options=[];
  for(const [field,label] of [['secure','Secure'],['httponly','HttpOnly'],['mirror','Mirroring']])
   if(c[field]!==null)options.push(label+(c[field]?' enabled':' disabled'));
  if(c.method==='hash'){
   if(c.hash_offset!==null)options.push('Hash offset '+c.hash_offset);
   if(c.hash_length!==null)options.push('Hash length '+c.hash_length);
  }
  if(options.length)box.append(el('p',options.join(' · ')));
  box.append(el('strong','First request · no cookie'),el('p',first),
   el('strong','Returning request'),el('p',later));
  if(c.secure===true&&!c.client_ssl){
   const alert=el('p',clearWarning);alert.className='siteWarning';box.append(alert);
  }
  if(c.client_ssl)box.append(el('p','HTTPS assumes successful client TLS termination.'));
  if(trace.fallback_persistence)box.append(el('p','Source address fallback is configured. Its use is unknown.'));
 }
 box.append(el('p','No cookie value was used. Browser behavior, persistence records, backend selection and delivery are unverified.'));
 return box;
}
