// Fixed catalogue comparisons only. Never rewrite a supplied draft or treat
// either observed declaration as deployment, traffic or recovery evidence.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {buildService} from '../public/rc91-service-builder.mjs';
import {links,alternatives} from '../public/rc88-rejection-data.mjs';
import {readObservation} from '../scripts/rc91-matrix.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const client='Use client-side context for Client SSL on the TCP listener.';
const transport={
 80:[76,client],
 81:[76,'Switch UDP to TCP and apply Client SSL on the client side.'],
 82:[78,'Apply Server SSL on the server side of the TCP listener.'],
 83:[78,'Switch UDP to TCP and apply Server SSL on the server side.'],
 84:[64,'Keep TCP and remove the conflicting UDP profile.'],
 85:[67,'Keep UDP and remove the conflicting TCP profile.'],
 86:[68,'Keep FastL4 on TCP and remove the separate TCP profile.'],
 87:[69,'Keep FastL4 on UDP and remove the TCP profile.'],
 88:[70,'Use the TCP profile for HTTP on this TCP listener.'],
 89:[70,'Move HTTP to TCP and replace the UDP profile with TCP.'],
 98:[100,'Add the HTTP profile required by Web Security.'],
 99:[100,'Switch UDP to TCP and add the HTTP profile for Web Security.'],
 110:[74,'Keep DNS over TCP. Replace the UDP profile with TCP and remove HTTP.'],
 111:[73,'Keep DNS over UDP and remove the HTTP profile.']
};
const remedy={
 89:'Match the UDP DNS profile with UDP on port 53.',
 91:'Match the TCP DNS profile with TCP on port 53.',
 93:client,
 95:'Use the example NAPT port range 4000–5000 instead of exceeding 65535.',
 97:'Inherit Client SSL settings from /Common/clientssl instead of the missing parent.',
 99:'Use enabled for blocking-mode. Confirm enforcement before applying this WAF policy.'
};

// The row numbers are zero-based positions in each frozen file, not the
// historical object numbers stored in variant.index. Additional controls
// have no equivalent RC.88 review link or need more specific guidance.
function variantTargets(r){
 const own=r.variants,other=r.followup,fix=r.remedies;
 return {
  18:[own[22],'Attach Web Security to the listener with the ASM policy.'],
  19:[own[22],'Add HTTP processing alongside Web Security and cookie persistence.'],
  30:[r.archive[434],'Replace FastHTTP with TCP and HTTP to retain source-address persistence.'],
  32:[fix[10],'Name the WAF rule qa_default and add Web Security. This example also attaches an HTTP request iRule that only returns.'],
  33:[own[8],'Keep one virtual server on the shared address and port. The duplicate listener is omitted.'],
  34:[own[8],'Use 192.0.2.82 for node B to match the member and avoid duplicating node A.'],
  35:[r.archive[507],'Declare and attach a return-only HTTP request iRule. Supply your intended rule logic separately.'],
  46:[own[8],'Apply Client SSL on the client side and retain Server SSL on the server side.'],
  49:[own[51],'Add a two-address SNAT pool and reference it from the virtual server.'],
  53:[own[8],'Remove the zero member ratio. The example uses round robin without an explicit ratio.'],
  54:[own[8],'Use HTTPS port 443 instead of the out-of-range port 65536.'],
  62:[other[118],'Limit the source to 192.0.2.0/24. This narrows the original /0 scope.'],
  63:[other[114],'Use 192.0.2.1/32 for a single source host.'],
  67:[other[116],'Restore HTTP processing alongside Web Security.'],
  74:[other[123],'Set renegotiation to disabled on the custom Client SSL profile.'],
  76:[fix[4],'Set min-active-members to two for this two-member pool. Verify the intended priority behavior.'],
  80:[other[124],'Keep a single self IP on the VLAN. The duplicate declaration is omitted.'],
  92:[r.archive[1086],'Compare with VLAN tag 301. Verify an available tag on the target network.'],
  95:[r.archive[1110],'Declare the CGNAT member as a bare /28 network without an empty options block.']
 };
}

function variants(r,records,accepted,add){
 const extras=variantTargets(r);
 for(const part of ['variants','followup']){
  const prefix=part==='variants'?'vx':'shopwest';
  for(const [i,row] of r[part].slice(0,100).entries()){
   const original=r.archive[row.index];
   assert.equal(original.text.replaceAll('/Common/qa_','/Common/'+prefix+'_'),row.text);
   if(!records[part].reports.every(peer=>peer[i][1].endsWith('_REJECTED')))continue;
   const link=links[original.sha256];
   const [specific,reason]=extras[i]??[];
   const source=specific?.text??alternatives[link?.[1]];
   // Never drop the source selector to "fix" a missing AFM list. The
   // unsupported GTM listener also has no like-for-like declaration here.
   if(!source)continue;
   const changePrefix=to=>source.replaceAll(/\/Common\/(?:vx|qa)_/g,'/Common/'+to+'_');
   // Only names on independently accepted, byte-identical variants count.
   const name=[prefix,'vx','qa'].find(p=>accepted.has(changePrefix(p)));
   assert.ok(name,part+'/'+i);
   let advice=(reason??guidance[i]??link[0]).replaceAll('/Common/qa_','/Common/'+name+'_');
   if(name!==prefix)advice+=' This separate lab example uses '+name+'_ object names.';
   add(part,i,changePrefix(name),advice);
  }
 }
}

// Specify the changed limit or administrative state where the archive
// describes the general correction but does not name its operational effect.
const guidance={
 37:'Set both member connection limits to 100. Check that limit against the required capacity.',
 38:'Set both node connection limits to 100. Check that limit against the required capacity.',
 66:'Compare session user-disabled for member A. This excludes it from new nonpersistent sessions.',
 70:'The example limits both members to one connection each. Choose limits that match your workload.',
 71:'The example limits both nodes to one connection each. Choose limits that match your workload.',
 79:'Use the /29 self IP prefix from the lab example. Check the subnet and VLAN on your target.'
};

function statuswords(r,add){
 for(const [i,row] of r.statuswords.entries()){
  const start=i-i%13;
  const field=row.text.match(/ (state|session) ([a-z-]+) /);
  assert.ok(field);
  const [,key,word]=field;
  const subject=row.module.includes('-member-')?'member':'node';
  if(key==='state'){
   const replacement={enabled:[6,'user-up'],invalid:[2,'unchecked'],dis:[1,'disabled'],unknown:[2,'unchecked']}[word];
   if(!replacement)continue;
   const [offset,value]=replacement;
   const text=r.statuswords[start+offset].text;
   assert.equal(text,row.text.replace(field[0],' state '+value+' '));
   add('statuswords',i,text,'Compare the '+subject+' state with '+value+'. This does not establish actual health.');
  }else if(word==='disabled'){
   // Never reverse an explicit disable request. Use the same target kind
   // and address family in the separately recorded administrative controls.
   const text=row.text.replace(' session disabled ',' session user-disabled ')
    .replaceAll('studio91_','edge91_').replaceAll(':8080 ',':8443 ')
    .replaceAll('198.18.92.','198.18.78.').replaceAll('198.18.91.','198.18.77.')
    .replaceAll('db8:92:','db8:78:').replaceAll('db8:91:','db8:77:');
   assert.ok(r.adminflags.some(c=>c.text===text));
   add('statuswords',i,text,'Use session user-disabled on the '+subject+'. This example uses edge91_ names, different addresses and member port 8443.');
  }else if(word==='enabled'||word==='invalid'){
   const text=r.statuswords[start+12].text;
   assert.equal(text,row.text.replace(field[0],' session user-enabled '));
   add('statuswords',i,text,'Use session user-enabled only if the '+subject+' should accept new sessions. Check its health separately.');
  }
 }
}

export async function linkedMappings(){
 assert.equal(arguments.length,0);
 await prepareFull();
 const r={},records={},accepted=new Set(),out=[];
 const parts=['variants','followup','transport','stacks','remedies','statuswords'];
 for(const part of [...parts,'adminflags',0,1,2,3,4,5,6]){
  const rows=r[part]=selectCases('rc88-full-asm-'+part);
  const record=records[part]=await readObservation(part);
  assert.equal(record.inputs,hash(JSON.stringify(rows.map(row=>hash(row.text)))));
  assert.equal(record.reports.length,2);
  for(const [i,row] of rows.entries()){
   if(record.reports.every(peer=>peer[i][1]==='ACCEPTED'))accepted.add(row.text);
  }
 }
 r.archive=Array.from({length:7},(_,i)=>r[i]).flat();
 function add(part,index,text,advice){
  const change=r[part][index].text;
  assert.ok(records[part].reports.every(rows=>rows[index][1].endsWith('_REJECTED')),part+'/'+index);
  assert.ok(accepted.has(text)&&text!==change&&advice,part+'/'+index);
  assert.doesNotMatch(change+text,/credential|@EPHEMERAL@|password|\bldap\b/i);
  out.push(Object.freeze({part,index,change,text,advice}));
 }
 variants(r,records,accepted,add);
 for(let mask=0;mask<32;mask++){
  const options=Object.fromEntries(['asm','apm','afm','dns','net'].map((name,i)=>[name,!!(mask&(1<<i))]));
  const i=2*mask+1;
  for(const part of ['stacks','transport']){
   const broken=buildService({...options,...(part==='stacks'?{missing:true}:{transport:'udp'})});
   assert.equal(broken.proposal,r[part][i].text);
   add(part,i,r[part][i-1].text,broken.remedy);
  }
 }
 for(let i=64;i<r.transport.length;i++){
  if(accepted.has(r.transport[i].text))continue;
  const protocol=i%2?'TCP':'UDP';
  const [target,advice]=transport[i]??[i^1,'Switch the listener protocol to '+protocol+' to match its profiles.'];
  add('transport',i,r.transport[target].text,advice);
 }
 for(let i=1;i<r.remedies.length;i+=2){
  add('remedies',i,r.remedies[i-1].text,remedy[i]??'Replace the missing pool reference with the pool declared by this service.');
 }
 statuswords(r,add);
 return Object.freeze(out);
}
