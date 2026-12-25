// Compare the same two TLS sides with independent access and WAF attachments.
// The access policy always ends in Deny. There are no credentials or AAA calls.
import {sniExamples} from './rc91-sni-examples.mjs';
import {accessExamples} from './rc91-access-examples.mjs';
export function tlsstackExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const service=accessExamples().find(r=>r.id==='waf-standard').text.trimEnd().split('\n');
 const tls=sniExamples();
 const rows=[];
 for(const group of ['https','access','waf','combined']){
  const access=['access','combined'].includes(group),waf=['waf','combined'].includes(group);
  function add(key,label,shape='standard'){
   const stacks=tls.find(r=>r.id==='bridge-'+shape).text.trimEnd().split('\n');
   const parts=stacks.filter(line=>line.startsWith('ltm profile '));
   const lines=service.filter(line=>line.startsWith('apm ')?access:
    line.startsWith('asm ')||line.startsWith('ltm policy ')?waf:!line.startsWith('ltm virtual '));
   let vip=stacks.find(line=>line.startsWith('ltm virtual ')).replaceAll('sni91_','path91_')
    .replace('198.51.100.184:443','198.51.100.181:443');
   if(access)vip=vip.replace('profiles { ','profiles { /Common/path91_access { } ');
   if(waf)vip=vip.replace('profiles { ','policies { /Common/path91_front } profiles { /Common/websecurity { } ');
   if(key==='collision')vip=vip.replace(' /Common/path91_server_a { context serverside }','');
   let text=[...lines,...parts,vip].join('\n').replaceAll('path91_','tls91_').replaceAll('sni91_','tls91_')+'\n';
   if(key==='collision')text=text.replace('server-ssl /Common/tls91_server_a ','server-ssl /Common/tls91_client_a ');
   if(key==='parent')text=text.replace('defaults-from /Common/clientssl','defaults-from /Common/tls91_absent');
   if(key==='backend')text=text.replace('defaults-from /Common/serverssl','defaults-from /Common/tls91_absent');
   if(key==='opposite')text=text.replace('defaults-from /Common/clientssl','defaults-from /Common/tls91_server_b');
   if(key==='nohttp')text=text.replace(' /Common/http { }','');
   if(key==='node')text=text.replace('ltm node /Common/tls91_node ','ltm node /Common/tls91_other ');
   if(key==='pool')text=text.replace(' pool /Common/tls91_pool profiles ',' pool /Common/tls91_absent profiles ')
     .replace(' pool /Common/tls91_pool policies ',' pool /Common/tls91_absent policies ');
   if(key==='optional')text=text.replace('server-name api.example.invalid sni-default false','server-name api.example.invalid sni-require true');
   if(key==='source')text=text.replace(' ip-protocol tcp ',' source 192.0.2.0/24 ip-protocol tcp ');
   rows.push(Object.freeze({id:group+'-'+key,group,label,text}));
  }
  add('standard','Distinct names and one default on each side');
  add('collision','Same profile path on both sides');
  add('parent','Missing client SSL parent');
  add('backend','Missing server SSL parent');
  add('opposite','Reference a server SSL parent from client SSL');
  add('nohttp','Remove the HTTP profile');
  add('node','Rely on the inline pool member address');
  add('pool','Reference a missing pool');
  add('optional','Require SNI for the second client profile');
  add('source','Limit clients to one source network');
  add('forward','Enable server-side SNI selection','forward');
  add('inherit','Override one inherited default per side','override');
  add('duplicate','Repeat the default name','same');
  add('nochoice','Omit the default on both sides','implicit');
  add('two','Configure two defaults per side','both');
  add('wrong','Reverse the contexts','swapped');
 }
 return Object.freeze(rows);
}

// Repeat both access groups using the accepted standard logout customization.
// Preserve the modern originals as independent controls.
export function tlsfixExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 return Object.freeze(tlsstackExamples().filter(r=>['access','combined'].includes(r.group)).map(r=>{
  const group=r.group==='access'?'classic':'protected';
  return Object.freeze({...r,group,id:r.id.replace(r.group+'-',group+'-'),
   text:r.text.replace('source modern type logout','source standard type logout')});
 }));
}

// Keep the same policy families and preserve TLS settings when the only
// required correction is the logout customization. Never edit customer text.
export function tlsstackPair(text){
 const rows=[...tlsstackExamples(),...tlsfixExamples()];
 const source=rows.find(row=>row.text===text);
 if(!source)return null;
 const {group,id}=source,key=id.slice(group.length+1);
 const target={access:'classic',combined:'protected'}[group]??group;
 const alternate=target!==group;
 const issues={
  collision:'Use different object paths for client and server SSL profiles.',
  parent:'Restore the client SSL parent.',
  backend:'Restore the server SSL parent.',
  opposite:'Reference a client SSL parent from client SSL.',
  node:'Use the same node name and address in the pool. Do not assign the same address to a second node.',
  pool:'Restore the referenced pool.',
  optional:'Clear the SNI requirement on the non-default profile.',
  duplicate:'Give the two client profiles distinct names.',
  nochoice:'Select a default on each TLS side.',
  two:'Leave exactly one default per TLS side.',
  wrong:'Attach client SSL on the client side and server SSL on the server side.'
 };
 if(key==='nohttp'&&target!=='https')issues.nohttp='Restore HTTP processing for the attached policy.';
 const issue=issues[key];
 if(!issue&&!alternate)return null;
 const destination=rows.find(row=>row.id===target+'-'+(issue?'standard':key));
 if(!destination)return null;
 const customization=alternate?'Use the standard logout customization for the Deny policy.':'';
 return [[customization,issue].filter(Boolean).join(' '),destination.text];
}
