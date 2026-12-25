// Site availability is supplied by the user. No probes, DNS packets or live state.
import {siteHistory} from './rc91-failover-history.mjs';

const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const members=['east','west'].map(site=>'/Common/site91_'+site+'_host:site91_'+site+'_service');
const phases={
 before:['Before · both available','available','available'],
 outage:['East outage','offline','available'],
 return:['East returns · both available','available','available'],
 west:['West outage','available','offline'],
 down:['Both offline','offline','offline'],
 unknown:['Health unknown','unknown','unknown']
};
export const failoverRequest=Object.freeze({
 source:'192.0.2.53',destination:'203.0.113.53',port:53,protocol:'udp',hostname:'',uri:'',
 dns_query:Object.freeze({name:'site91.example.invalid',health:Object.freeze({[members[0]]:'available',[members[1]]:'available'})})
});

export function historicalSites(){
 const box=el('details');
 box.id='vDnsHistory';
 box.append(el('summary','Earlier DNS replies · RC.41 lab'));
 const {version,build,phases:observed,proposalVerified}=siteHistory;
 if(proposalVerified!==false)return box;
 box.append(el('p','Separate isolated lab on TMOS '+version+' build '+build+'. These recorded replies do not verify this proposal or current site health.'));
 const list=el('ul');
 for(const {phase,eastReplies,westReplies} of observed)
  list.append(el('li',phases[phase][0]+' · '+eastReplies+' east, '+westReplies+' west'));
 box.append(list,el('p','The earlier lab needed a local prober for health checks. Timings, DNS caches and recovery on this service remain unverified.'));
 return box;
}

const path=/^\/Common\/[A-Za-z][A-Za-z0-9_-]{0,62}:[A-Za-z][A-Za-z0-9_-]{0,62}$/;
const names=['available','offline','unknown'];
export function dnsQueryMatches(input,echo){
 if(input===undefined)return echo===undefined;
 if(!echo||input.name.toLowerCase().replace(/\.$/,'')!==echo.name||!echo.health||
   typeof echo.health!=='object'||Array.isArray(echo.health))return false;
 const entries=Object.entries(input.health);
 return entries.length<=2&&Object.keys(echo.health).length===entries.length&&
  entries.every(([key,status])=>path.test(key)&&names.includes(status)&&Object.hasOwn(echo.health,key)&&echo.health[key]===status);
}

export function checkDnsSite(trace,query){
 const d=trace.dns_site;
 if(!query)return d===undefined;
 if(!d||d.traffic_verified!==false||d.response_verified!==false||d.health_verified!==false||
    d.native_verified!==false||typeof d.reason!=='string'||!d.reason)return false;
 const states=Object.values(query.health);
 const empty=d.member===null&&d.address===null&&d.port===null;
 if(d.status==='UNRESOLVED')return empty;
 if(trace.dns?.status!=='CANDIDATE'||states.length!==2||states.includes('unknown'))return false;
 if(d.status==='NO_AVAILABLE')return empty&&states.every(s=>s==='offline');
 return d.status==='CANDIDATE'&&typeof d.member==='string'&&path.test(d.member)&&
  query.health[d.member]==='available'&&Number.isInteger(d.port)&&d.port>0&&d.port<=65535&&
  typeof d.address==='string'&&d.address.split('.').length===4&&
  d.address.split('.').every(octet=>/^(0|[1-9]\d{0,2})$/.test(octet)&&Number(octet)<=255);
}

export function dnsSiteSelection(trace,query){
 if(!checkDnsSite(trace,query))throw Error();
 const d=trace.dns_site,box=el('div');
 const labels={CANDIDATE:'Candidate site',NO_AVAILABLE:'No available site under these assumptions',UNRESOLVED:'Site choice unresolved'};
 box.className='flowDnsSite';
 box.append(el('strong',labels[d.status]),el('p','A query · '+query.name));
 if(d.status==='CANDIDATE')box.append(el('p',d.member),el('p','Address · '+d.address+' · Service port '+d.port));
 box.append(el('p',d.reason),el('p','Site health is assumed. An A record carries no port. No probe, DNS answer or failover time was verified.'));
 return box;
}

// Only exact lab inputs get presets. Customer inputs start with blank health fields.
export function mountDnsQuery({panel,button,sample,https,clear,run}){
 const lab=Boolean(sample?.dns_query);
 const box=el('div'),fields=el('div'),controls=el('div'),advanced=el('details');
 box.id='vDnsQuery';
 const mode=el('select');
 function field(parent,id,title,input=el('input')){
  const label=el('label',title);
  input.id='vDns'+id;input.autocomplete='off';input.spellcheck=false;
  label.append(input);parent.append(label);
  return input;
 }
 mode.add(new Option('Trace the listener only','off'));
 mode.add(new Option('Model an A query and site health','on'));
 field(box,'Enabled','DNS site failover',mode);
 mode.value=lab?'on':'off';
 controls.hidden=!lab;
 controls.append(el('p','Use UDP or TCP on port 53. Leave HTTP and TLS fields blank. Each trace uses independent health assumptions. Recovery delays and cached answers are unknown.'));
 const phase=el('select');
 if(lab){
  for(const [key,[label]] of Object.entries(phases))phase.add(new Option(label,key));
  phase.add(new Option('Custom assumptions','custom'));
  field(controls,'Phase','Site health scenario',phase);
 }
 const name=field(fields,'Name','Wide IP name');
 name.value=lab?sample.dns_query.name:'';
 name.placeholder='www.example.invalid';
 const entries=members.map((member,index)=>{
  const row=el('div'),state=el('select');
  row.className='flowFields';
  const key=field(row,'Member'+index,'Member '+(index+1)+' · /Common/server:service');
  key.value=lab?member:'';
  for(const value of names)state.add(new Option(value,value));
  state.value=lab?'available':'unknown';
  field(row,'Health'+index,'Assumed health',state);
  fields.append(row);
  for(const node of [key,state])node.oninput=()=>{phase.value='custom';clear()};
  return {key,state};
 });
 advanced.append(el('summary','Query name and member health'),fields);
 advanced.open=!lab;
 controls.append(advanced);
 const actions=el('div');
 actions.className='flowFields';
 function action(key,text,callback){
  const b=el('button',text);
  b.id='vDns'+key;b.type='button';b.onclick=()=>{if(!button.disabled)callback()};
  actions.append(b);
 }
 function enable(on){
  mode.value=on?'on':'off';controls.hidden=!on;
 }
 if(lab){
  phase.oninput=()=>{
   if(phase.value==='custom')advanced.open=true;
   else entries.forEach(({key,state},i)=>{key.value=members[i];state.value=phases[phase.value][i+1]});
   clear();
  };
  for(const transport of ['udp','tcp'])action(transport==='udp'?'Udp':'Tcp','Trace '+transport.toUpperCase(),()=>{
   enable(true);run({...sample,protocol:transport});
  });
  if(https)action('Web','Trace east HTTPS',()=>{enable(false);run({...https,protocol:'tcp',source:'192.0.2.25'})});
  box.append(controls,el('p','These shortcuts reset the connection fields to the lab endpoints. DNS uses a sample resolver.'+
   (https?' HTTPS targets east directly regardless of DNS site choice.':'')),actions);
 }else box.append(controls);
 mode.oninput=()=>{enable(mode.value==='on');clear()};
 name.oninput=clear;
 panel.insertBefore(box,button);
 return {
  reset:()=>enable(false),
  read(){
   if(mode.value!=='on')return {};
   const health={};
   for(const {key,state} of entries){
    const member=key.value.trim();
    if(!member)continue;
    if(!path.test(member)||Object.hasOwn(health,member)){
     advanced.open=true;
     throw Error('Use distinct /Common/server:service paths for the DNS members.');
    }
    health[member]=state.value;
   }
   return {dns_query:{name:name.value.trim(),health}};
  }
 };
}
