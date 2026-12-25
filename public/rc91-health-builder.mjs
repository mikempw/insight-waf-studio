// Fixed example descriptions show configuration intent. The strict worker
// computes monitor thresholds and hypothetical member eligibility separately.
import {healthExamples} from './rc91-health-examples.mjs';
import {probesExamples} from './rc91-probes-examples.mjs';
import {limitsExamples} from './rc91-limits-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';

const profiles=['asm,ltm','apm,ltm'];
const groups={builtin:'Built-in checks',custom:'Custom checks',chain:'Inherited HTTP check'};
const protocols={http:'HTTP',https:'HTTPS',tcp:'TCP'};
const handling={queue:'Connection queue',ramp:'Slow ramp',actions:'Actions and retries'};
const labels={
 standard:'HTTP and TCP',single:'HTTP only',opposite:'TCP and HTTP',any:'1 of 2 checks',every:'2 of 2 checks',
 majority:'2 of 3 checks',all:'All 3 checks',zero:'0 of 2 checks',excess:'3 of 2 checks',negative:'−1 of 2 checks',
 conjunction:'List joined with and',bare:'Minimum without of',one:'1 of 1 check',repeat:'HTTP and HTTP',
 'repeated-list':'2 of 2 identical checks','repeated-majority':'2 of 3 with a repeat',missing:'Missing second check',
 'missing-list':'Missing list entry',short:'Short names',mixed:'Same check, two names',member:'A · TCP only',
 'member-none':'A · No checks','member-missing':'A · Missing check','member-min':'A · 1 of 2 checks',
 node:'Node A · TCP','node-missing':'Node A · Missing check',late:'Service declared first',parent:'Missing parent',
 'wrong-kind':'TCP parent for HTTP',self:'Self as parent',omit:'No rule specified',none:'Checks disabled',
 default:'Use default',incomplete:'Unfinished and',either:'HTTP or TCP'
};
const rows=[...healthExamples(),...probesExamples(),...limitsExamples()];
const byText=new Map(rows.map(row=>[row.text,row]));
const byId=new Map(rows.map(row=>[row.id,row]));
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const guidance={
 standard:'Compare a lost HTTP check with a lost member. Each member needs both HTTP and TCP.',
 single:'One HTTP check is configured. Compare the standard settings to add a separate TCP check.',
 opposite:'The same two checks are listed in reverse order. The pool still asks for both.',
 any:'A TCP response alone could satisfy this rule even when HTTP is failing.',
 every:'Both checks must pass for a member to satisfy the rule.',
 majority:'One failed check per member can leave two passing. Check whether the tests are independent.',
 all:'Every listed check is required. Review how one failing check affects the entire pool.',
 zero:'Use a positive minimum. To disable pool checks intentionally, review the explicit none example.',
 excess:'Only two checks are listed. Choose a reachable minimum or add a distinct check.',
 negative:'Use a positive minimum no greater than the number of distinct checks.',
 conjunction:'Use a space-separated list inside min N of { … }, or join required checks with and outside the list.',
 bare:'Include of between the minimum and the monitor list.',
 one:'Compare a single check with the equivalent direct monitor reference.',
 repeat:'List each monitor once. Repeating it does not give independent coverage.',
 'repeated-list':'Choose two distinct checks or require one check once.',
 'repeated-majority':'The two HTTP references point to the same check. Review the minimum with distinct checks.',
 missing:'The second check is undeclared. Point it at a configured monitor or supply its definition.',
 'missing-list':'A lower minimum does not define a missing monitor. Check every reference in the list.',
 short:'Review the partition for each short name. Compare fully qualified references.',
 mixed:'The short and qualified names can refer to the same monitor. Use distinct qualified references.',
 member:'A has a separate TCP setting. Check its rule before applying the pool assumption to A.',
 'member-none':'A explicitly sets its monitor to none. Do not assume the pool checks govern A.',
 'member-missing':'The override on A references a missing monitor. Restore the reference or review pool inheritance.',
 'member-min':'A has a separate minimum. Compare A with B and C before relying on the pool minimum.',
 node:'TCP service checks belong on a pool or a member with a service port. Review node health separately.',
 'node-missing':'Node A references a missing check. Review node-level health separately from pool membership.',
 late:'The pool appears before its monitor definitions. Compare the same declaration with dependencies first.',
 parent:'An HTTP parent is missing. Define the correct parent or use a compatible built-in HTTP monitor.',
 'wrong-kind':'The HTTP monitor inherits from TCP. Check the monitor type of each parent.',
 self:'The HTTP monitor points to itself. Choose a separate parent to break the cycle.',
 omit:'No pool monitor is specified. Check the effective configuration before assuming active health checks.',
 none:'Pool checks are explicitly disabled. A failed application could still receive traffic.',
 default:'Review this reference against the monitor inventory. Use an explicit path to the intended check.',
 incomplete:'Add the second monitor after and, or remove the unfinished conjunction.',
 either:'To require either check, compare min 1 of { … } with this expression.'
};
// Only fixed monitor rows enter this view. Preserve explicit values and
// show which ones come from the declared parent, without guessing defaults.
const topics={
 'Interval and timeout':{standard:'5 s interval · 16 s timeout',inherit:'Built-in defaults',fast:'1 s interval · 4 s timeout',
  equal:'Equal interval and timeout',slow:'Interval over timeout',zero:'Zero interval',negative:'Negative interval',
  'timeout-zero':'Zero timeout','timeout-negative':'Negative timeout'},
 'Healthy members and recovery':{up:'Up interval · 10 s','up-zero':'Up interval · 0 s','up-fast':'Up interval · 1 s',
  'up-slow':'Up interval · 20 s','up-negative':'Negative up interval',delay:'Delay · 15 s','delay-long':'Delay · 60 s',
  'delay-negative':'Negative delay',manual:'Manual resume','manual-delay':'Manual with delay'},
 'Destination and routing':{port:'Service port',wildcard:'Member IP and port','bad-port':'Port above 65535',fixed:'Fixed destination',
  transparent:'Transparent mode','transparent-fixed':'Transparent with target'},
 'Request and response':{exchange:'Request and response',send:'Request only',receive:'Response pattern only',
  empty:'Empty request',reverse:'Reverse without pattern','reverse-pattern':'Reverse with pattern','reverse-delay':'Reverse with delay'},
 'Custom parent':{child:'Inherited timing','child-interval':'Override interval','child-timeout':'Override timeout','child-reverse':'Inherit request and reverse'}
};
const hints={
 standard:'Compare the check interval with the timeout. Probe frequency and detection time depend on the running service.',
 inherit:'The built-in parent supplies the settings. Inspect that parent on the target before relying on its timing.',
 fast:'More frequent checks increase traffic to the service. Confirm the probe load and expected response time.',
 equal:'The interval equals the timeout, leaving no margin between checks. Compare a longer timeout.',
 slow:'The timeout is shorter than the interval. Compare a timeout that allows another check.',
 zero:'A zero interval needs review. Compare a positive interval before counting on periodic probes.',
 negative:'The interval is negative. Choose a positive number of seconds.',
 'timeout-zero':'Do not rely on a zero timeout for outage detection. Compare a timeout longer than the interval.',
 'timeout-negative':'The timeout is negative. Choose a timeout longer than the interval.',
 up:'Review how often a healthy member is checked compared with one awaiting recovery.',
 'up-zero':'Check how the regular interval applies when the up interval is zero.',
 'up-fast':'Checking healthy members more often can add load across the pool.',
 'up-slow':'The healthy interval exceeds the timeout. Compare a shorter healthy interval.',
 'up-negative':'Choose a nonnegative up interval. Review how it relates to the regular interval.',
 delay:'A delay before reuse can give an application time to warm up after a successful check.',
 'delay-long':'This delay exceeds the timeout. Check how long a recovering member should wait before rejoining.',
 'delay-negative':'A recovery delay cannot represent negative time. Compare a nonnegative delay.',
 port:'Check the configured port against every member. A fixed port can differ from a later service change.',
 wildcard:'The wildcard is intended to follow each member address and service port. Verify those endpoints.',
 'bad-port':'65536 exceeds the TCP port range. Use the intended service port between 1 and 65535.',
 fixed:'All three checks target the same address. A response from it cannot establish the health of each application.',
 transparent:'Specify a fixed endpoint for this transparent check. Confirm routing through each member before choosing an address.',
 'transparent-fixed':'The fixed destination must be reachable through each member. Confirm forwarding and the return path.',
 exchange:'Confirm that the expected service responds to this exact request with the configured pattern.',
 send:'No response pattern is explicit. Verify that the check distinguishes an application error from a successful response.',
 receive:'Only a response pattern is explicit. Confirm what request, if any, the parent supplies.',
 empty:'An empty request is explicit. Verify whether the service can send the expected response without a request.',
 reverse:'Specify a request and response pattern for this reverse check. A matching response changes the meaning of the result.',
 'reverse-pattern':'A reverse check changes how a matching response is interpreted. Confirm which response should mark a member down.',
 'reverse-delay':'Remove the recovery delay from this reverse check. Review how quickly members should return after recovery.',
 manual:'Manual resume can require operator action before traffic returns. Identify who should restore a member.',
 'manual-delay':'A delay alone cannot confirm manual recovery. Decide whether reactivation needs operator action.',
 child:'The child supplies no timing override. Inspect the parent interval and timeout together.',
 'child-interval':'The child interval exceeds its parent’s timeout. Compare the unchanged parent settings.',
 'child-timeout':'The child timeout is below its parent’s interval. Compare the unchanged parent settings.',
 'child-reverse':'The request and response pattern come from the parent. Check their meaning before reversing the result.'
};
function probeOptions(choice,options){
 choice.replaceChildren();
 const entries=new Map(options.map(r=>[r.id.slice(r.group.length+1),r]));
 for(const [title,names] of Object.entries(topics)){
  const group=el('optgroup');
  group.label=title;
  for(const [key,name] of Object.entries(names)){
   const row=entries.get(key);
   if(row)group.append(new Option(name,row.id));
  }
  choice.append(group);
 }
}
function probeSettings(row){
 const key=row.id.slice(row.group.length+1),protocol=protocols[row.group];
 const declaration=name=>{
  const start='ltm monitor '+row.group+' /Common/health91_'+name+' { ';
  const line=row.text.split('\n').find(s=>s.startsWith(start));
  if(!line)return null;
  const pairs=[...line.slice(start.length,-2).matchAll(/([\w-]+) ("(?:[^"\\]|\\.)*"|\S+)/g)];
  return Object.freeze(Object.fromEntries(pairs.map(([,field,value])=>[field,value])));
 };
 const fields=declaration('probe'),parent=declaration('parent');
 const port=row.group==='https'?8443:8080;
 const advice=hints[key]+(protocol==='TCP'?' A TCP connection alone cannot confirm HTTP readiness.':
  protocol==='HTTPS'?' Confirm that the backend speaks HTTPS and supports the required TLS settings.':
  ' Confirm that the backend speaks HTTP on the monitored port.');
 return Object.freeze({key,protocol,fields,parent,port,advice});
}
function probeCards(row,card){
 const {protocol,fields,parent,port}=row.probe;
 const show=(key,unit='')=>fields[key]!==undefined?fields[key]+unit:
  parent?.[key]!==undefined?parent[key]+unit+' (parent)':'Not explicit';
 const optional=(title,field,unit='')=>fields[field]!==undefined||parent?.[field]!==undefined?
  [title+' · '+show(field,unit)]:[];
 card(protocol+' monitor · '+row.rule,'Parent · '+fields['defaults-from'],
  ...(parent?['Built-in parent · '+parent['defaults-from']]:[]),
  'Destination · '+show('destination'),...optional('Transparent','transparent'),
  'Member port · '+port+(row.group==='https'?' · Server SSL profile attached':''));
 card('Check timing','Interval · '+show('interval',' s'),'Timeout · '+show('timeout',' s'),
  ...optional('Up interval','up-interval',' s'),...optional('Time until up','time-until-up',' s'),
  ...optional('Manual resume','manual-resume'));
 if(['send','recv','reverse'].some(field=>fields[field]!==undefined||parent?.[field]!==undefined))
  card('Request and response','Send · '+show('send'),'Receive pattern · '+show('recv'),...optional('Reverse','reverse'));
}
function probeCandidate(row){
 const alternatives={'up-negative':'up-zero','delay-negative':'delay','bad-port':'port',
  transparent:'transparent-fixed',reverse:'reverse-pattern','reverse-delay':'reverse-pattern',
  'child-interval':'child','child-timeout':'child'};
 const key=alternatives[row.probe.key];
 const other=byId.get(key?row.group+'-'+key:row.repair);
 return other?.group===row.group?other:null;
}
function probeDifference(row,other){
 const {fields}=row.probe,next=probeSettings(other).fields;
 const changed=[...new Set([...Object.keys(fields),...Object.keys(next)])]
  .filter(key=>fields[key]!==next[key])
  .map(key=>key+' · '+(fields[key]??'not explicit')+' → '+(next[key]??'not explicit'));
 return [row.advice,'Compare the '+row.probe.protocol+' settings.',changed.join(' • ')+'.',
  'Verify that the new settings preserve the intended service check.'].join(' ');
}
// Show only explicitly declared values. A member limit isn't a pool limit,
// and two action fields need not mean the same thing for existing flows.
function limitSettings(row,pool){
 const [,rule,tail]=pool.match(/ min-active-members 1 monitor (\S+) (.+) \}$/);
 const fields=Object.freeze(Object.fromEntries([...tail.matchAll(/([\w-]+) (\S+)/g)].map(([,key,value])=>[key,value])));
 const memberLimit=pool.match(/ connection-limit (\d+) /)?.[1];
 const immediate=row.text.match(/ service-down-immediate-action (\w+) /)?.[1];
 const key=row.id.slice(row.group.length+1);
 const action=fields['service-down-action'];
 const queue=fields['queue-on-connection-limit'];
 const explicit=parts=>parts.map(k=>fields[k]).filter(value=>value!==undefined);
 const values=explicit(['queue-depth-limit','queue-time-limit','slow-ramp-time','reselect-tries']);
 const caution=values.some(n=>Number(n)<0||Number(n)>=65535)||[queue,action,immediate].includes('invalid')||
  immediate==='reselect'||(queue==='enabled'&&!memberLimit);
 let advice;
 if(row.group==='queue'){
  const notes={
   off:'The limits are still declared, but queuing is disabled. Review the toggle before relying on them.',
   toggle:'No explicit queue depth or time limit is set. Inspect the effective settings on the target.',
   none:'This queue has no explicit member or node connection limit. In the lab checks, one positive member or node limit was enough, even with zero on a member of a capped node. A virtual server limit alone was insufficient. Compare 20 connections per member. Node limits have separate scope and may affect other services.',
   empty:'Both queue limits are zero. Check how the target interprets zero before relying on a bound.',
   bad:'Choose enabled or disabled. Enabling the queue changes how new connections are handled.',
   'depth-only':'A depth alone does not enable queuing. Review the toggle and the wait limit.',
   'time-only':'A time limit alone does not enable queuing. Review the toggle and the depth limit.'
  };
  advice=notes[key]??'Check how many requests can wait and for how long. Confirm queue time units and align the limit with client timeouts.';
 }else if(row.group==='ramp'){
  const notes={
   queue:'Compare limits during recovery. The queue, ramp and reselection settings affect different parts of a connection.',
   disabled:'Both ramp time and reselection attempts are zero. Confirm whether recovered members should take traffic immediately.',
   'ramp-only':'Only the ramp is explicit. Confirm the pool method and the service’s capacity after recovery.',
   'retry-only':'Retries are explicit without an explicit service-down action. Review both settings independently.'
  };
  advice=notes[key]??'Slow ramp controls the return to service. Review the retry budget separately and check whether clients can repeat requests safely.';
 }else{
  const meanings={none:'Confirm the desired behavior when a member becomes unavailable.',drop:'Check how clients handle dropped traffic and retries.',
   reset:'Check whether clients can recover from a connection reset.',reselect:'Confirm that another member can safely handle the request.',
   invalid:'Choose a supported pool action. Review what should happen to established connections.'};
  const detail=immediate==='invalid'?'Check the virtual server action against the supported choices.':
   immediate==='reselect'?'Configure reselection on the pool. Compare none as the immediate action on the virtual server.':
   immediate?'Compare both action fields separately. Check their interaction on established connections.':
   queue?'Queuing new connections does not demonstrate recovery of existing connections.':'Review how zero retries affects this action.';
  advice=meanings[action]+' '+(key==='standard'?'Review the retry budget.':detail);
 }
 if(values.some(n=>Number(n)<0))advice='Choose a nonnegative value. '+advice;
 else if(Number(fields['reselect-tries'])>65535)advice='Reselection attempts exceed 65535. Choose a smaller retry budget. '+advice;
 else if(values.some(n=>Number(n)>4294967295))advice='The value exceeds 4294967295. Choose a smaller limit. '+advice;
 else if(values.some(n=>Number(n)>=65535))advice='This is a boundary test. Choose a practical value for your service. '+advice;
 return Object.freeze({rule,fields,memberLimit,immediate,advice,caution});
}
function limitCards(row,card){
 const {fields:f,memberLimit,immediate}=row.limits;
 const show=(key,suffix='')=>f[key]===undefined?'Not explicit':f[key]+suffix;
 card('HTTP service · 198.51.100.95:80','A and B · priority 10','C · priority 5','Monitor · '+row.rule,
  'Connection limit per member · '+(memberLimit??'Not explicit'),'Node limit · Not explicit');
 if(row.group==='queue'||f['queue-on-connection-limit'])
  card('Connection queue','Queue on limit · '+show('queue-on-connection-limit'),
   'Depth limit · '+show('queue-depth-limit'),'Time limit · '+show('queue-time-limit'));
 if(row.group!=='queue')
  card('Recovery settings','Slow ramp · '+show('slow-ramp-time',' s'),
   'Reselection attempts · '+show('reselect-tries'),'Pool action · '+show('service-down-action'),
   'Virtual server immediate action · '+(immediate??'Not explicit'));
}
function limitOptions(choice,options){
 const titles={queue:'Connection queue',ramp:'Recovery settings',depth:'Queue depth limit',time:'Queue time limit',
  slow:'Slow ramp time',retry:'Reselection attempts',actions:'Actions'};
 const names={queue:{standard:'Depth 40 · Time 500',off:'Queuing off',toggle:'Toggle only',none:'No member limit',
  empty:'Both limits zero',bad:'Unknown toggle','depth-only':'Depth only','time-only':'Time only'},
  ramp:{standard:'30 s · 2 attempts',queue:'Ramp with queue',disabled:'Both values zero','retry-only':'Retries only','ramp-only':'Slow ramp only'},
  actions:{standard:'Reselect · 2 attempts'}};
 const section=new Map();
 choice.replaceChildren();
 for(const row of options){
  const key=row.id.slice(row.group.length+1);
  let title=titles[row.group],name=names[row.group][key];
  if(!name&&row.group==='actions'){
   const [pool,vip]=key.split('-');
   title='Pool action · '+pool;
   name=pool[0].toUpperCase()+pool.slice(1)+' · '+(vip==='queue'?'with queue':vip==='zero'?'zero retries':'VIP '+vip);
  }else if(!name){
   const [,kind,value]=key.match(/^(depth|time|slow|retry)-(-?\d+)$/);
   title=titles[kind];name={depth:'Depth',time:'Time',slow:'Ramp',retry:'Retries'}[kind]+' · '+value;
  }
  if(!section.has(title)){
   const group=el('optgroup');group.label=title;
   section.set(title,group);choice.append(group);
  }
  section.get(title).append(new Option(name,row.id));
 }
}
function limitCandidate(row){
 // Keep the queue, retry count and independently valid virtual action.
 // Reselect belongs only on the pool in this example family.
 const key=row.id.match(/^actions-invalid-(none|drop|reset|queue|zero|invalid|reselect)$/)?.[1];
 const vip=key==='invalid'||key==='reselect'?'none':key;
 const other=byId.get(vip?'actions-reselect-'+vip:row.repair);
 return other?.group===row.group?other:null;
}
function limitDifference(row,other){
 const explicit=({fields,memberLimit,immediate})=>({...fields,'connection-limit':memberLimit,'service-down-immediate-action':immediate});
 const before=explicit(row.limits),after=explicit(healthDraft(other.id,row.profile).limits);
 const changes=[...new Set([...Object.keys(before),...Object.keys(after)])]
  .filter(key=>before[key]!==after[key])
  .map(key=>key+' · '+(before[key]??'not explicit')+' → '+(after[key]??'not explicit'));
 return [row.advice,changes.join(' • ')+'.','Check the alternative offline. Configuration acceptance alone cannot verify rollback or traffic behavior.'].join(' ');
}
export function healthDraft(id,profile){
 const row=byId.get(id);
 if(!row||!profiles.includes(profile))throw Error('Select a pool example and modeled profile.');
 const key=id.slice(row.group.length+1);
 const lines=row.text.split('\n');
 const pool=lines.find(line=>line.startsWith('ltm pool /Common/health91_pool '));
 const rule=pool.match(/ min-active-members 1 monitor (.+) \}$/)?.[1]??'Omitted';
 const request=Object.freeze({source:'192.0.2.8',destination:'198.51.100.95',port:80});
 if(Object.hasOwn(handling,row.group)){
  const limits=limitSettings(row,pool);
  return Object.freeze({...row,profile,base:modeledBaseline(profile),request,limits,
   rule:limits.rule,advice:limits.advice,deploymentEnabled:false});
 }
 if(Object.hasOwn(protocols,row.group)){
  const probe=probeSettings(row);
  return Object.freeze({...row,profile,base:modeledBaseline(profile),request,rule,probe,
   advice:probe.advice,deploymentEnabled:false});
 }
 const member=pool.match(/ priority-group 10 monitor (.+?) \} \/Common\/health91_b:/)?.[1];
 const node=lines.find(line=>line.startsWith('ltm node /Common/health91_a ')).match(/ monitor (.+) \}$/)?.[1];
 const definitions=lines.filter(line=>line.startsWith('ltm monitor ')).map(line=>{
  const [,kind,name,parent,interval,timeout]=line.match(/^ltm monitor (\w+) \/Common\/(\w+) \{ defaults-from \/Common\/(\w+) interval (\d+) timeout (\d+) \}$/);
  return kind.toUpperCase()+' · '+name+' inherits '+parent+' · interval '+interval+' s · timeout '+timeout+' s';
 });
 const tls=row.group==='builtin'&&['majority','all'].includes(key);
 const advice=guidance[key]+(tls?' This plain HTTP service may fail an HTTPS check. Verify the protocol at the monitored port.':'');
 return Object.freeze({...row,base:modeledBaseline(profile),profile,rule,member,node,
  definitions:Object.freeze(definitions),advice,request,deploymentEnabled:false});
}
export function healthForInputs(base,text,profile){
 const row=byText.get(text);
 return row&&profiles.includes(profile)&&base===modeledBaseline(profile)?healthDraft(row.id,profile):null;
}
function candidate(row){
 if(!row?.repair)return null;
 if(row.limits)return limitCandidate(row);
 if(row.probe)return probeCandidate(row);
 const key=row.id.slice(row.group.length+1);
 const alternatives={conjunction:'any',bare:'any',either:'any','missing-list':'any',zero:'any',
  negative:'any',excess:'every','member-missing':'member'};
 return byId.get(alternatives[key]?row.group+'-'+alternatives[key]:row.repair);
}
// This pair is a proposal only. serviceComparison checks the exact receipts
// from both profiles before offering the comparison in the review.
export function healthPair(base,text,profile){
 const row=healthForInputs(base,text,profile),other=candidate(row);
 if(!other||other.text===text)return null;
 if(row.limits)return [limitDifference(row,other),other.text];
 if(row.probe)return [probeDifference(row,other),other.text];
 const key=row.id.slice(row.group.length+1);
 const difference={
  zero:'This changes the minimum from zero to one. It enables a health requirement.',
  negative:'This raises the minimum to one check.',
  excess:'This lowers the minimum to two, keeping both existing checks.',
  'member-missing':'This points the override at TCP. It does not require HTTP on A.',
  'missing-list':'This substitutes the TCP check while keeping the minimum at one.',
  node:'This removes the node override. Check whether a separate node check is needed.',
  'node-missing':'This removes the missing node check. Confirm the intended node policy separately.'
 }[key]??'';
 const advice=[row.advice,difference,'Compare “'+other.label+'” in the same monitor family. Check the intended health policy before adopting it.'].filter(Boolean).join(' ');
 return [advice,other.text];
}
export async function healthComparison(base,text,profile){
 if(!healthForInputs(base,text,profile))return null;
 const {serviceComparison}=await import('./rc91-service-comparison.mjs');
 return serviceComparison(base,text,profile);
}

function describe(row){
 const box=el('section'),list=el('ul');
 box.className='siteDiagram';
 box.setAttribute('aria-label',row.limits?'Declared connection handling':'Declared monitor settings');
 function card(label,...lines){
  const item=el('li');
  item.append(el('strong',label),...lines.map(line=>el('span',line)));
  list.append(item);
 }
 if(row.limits){
  limitCards(row,card);
  const advice=el('p',row.advice);
  if(row.limits.caution)advice.className='siteWarning';
  box.append(list,advice,el('p','Recorded results cover configuration validation only. Trace a new connection to inspect the configured path. Queue behavior, recovery time and existing connections were not tested under load.'));
  return box;
 }
 if(row.probe){
  probeCards(row,card);
  const advice=el('p',row.advice);
  const {fields,parent}=row.probe;
  const interval=Number(fields.interval??parent?.interval),timeout=Number(fields.timeout??parent?.timeout);
  if(interval>=timeout||interval<=0||timeout<=0)advice.className='siteWarning';
  box.append(el('p','HTTP listener · 198.51.100.95:80 → A and B at priority 10, C at priority 5.'),
   list,advice,el('p','Recorded results cover configuration validation only. The trace shows modeled health rules or flags unresolved settings. No probe ran and no response or recovery time was measured.'));
  return box;
 }
 card('Pool rule',row.rule,...(row.member?['Member A · '+row.member]:[]),...(row.node?['Node A · '+row.node]:[]));
 card('HTTP service · 198.51.100.95:80','A and B · priority 10','C · priority 5','Minimum active members · 1','All three use port 8080.');
 if(row.definitions.length)card('Custom monitors',...row.definitions);
 box.append(list,el('p',row.advice),el('p','The pool rule checks each member. The priority minimum counts members. Trace a request after verification to compare a loss of checks with normal eligibility. No probes are sent.'));
 return box;
}
export function healthReview(row){
 const review=el('details');
 review.id='vHealthReview';review.open=true;
 review.append(el('summary',row.limits?'Configured connection handling':'Configured pool health checks'),describe(row));
 return review;
}
export function mountHealthBuilder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vHealth'+key;
  label.append(select);settings.append(label);
  return select;
 }
 const focus=field('Focus','Compare'),profile=field('Profile','Modeled profile');
 const group=field('Group','Monitor family'),choice=field('Case','Health check rule');
 const views={
  rules:['Pool rules',groups,'Monitor family','Health check rule'],
  settings:['Monitor settings',protocols,'Monitor protocol','Monitor configuration'],
  limits:['Connection handling',handling,'Pool setting','Configuration']
 };
 for(const [key,[title]] of Object.entries(views))focus.add(new Option(title,key));
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 const preview=el('details'),code=el('pre'),map=el('div'),error=el('p'),note=el('p');
 map.id='vHealthMap';code.id='vHealthPreview';
 note.setAttribute('role','status');error.setAttribute('role','alert');
 preview.append(el('summary','Preview configuration'),code);
 const check=el('button','Verify monitors offline'),reset=el('button','Preview alternative rule');
 check.type=reset.type='button';
 check.id='vHealthGenerate';reset.id='vHealthStandard';
 root.replaceChildren(el('p','Compare health checks and connection handling for three pool members. Some examples contain deliberate errors.'),
  settings,note,map,preview,check,reset,error);
 const current=()=>healthDraft(choice.value,profile.value);
 function render(){
  const row=current();
  code.textContent=row.text;
  map.replaceChildren(describe(row));
  reset.hidden=!row.repair;
  error.textContent=note.textContent='';
 }
 function populate(key='standard'){
  const options=rows.filter(r=>r.group===group.value);
  if(focus.value==='settings')probeOptions(choice,options);
  else if(focus.value==='limits')limitOptions(choice,options);
  else choice.replaceChildren(...options.map(r=>new Option(labels[r.id.slice(r.group.length+1)]??r.label,r.id)));
  const next=group.value+'-'+key;
  choice.value=byId.has(next)?next:group.value+'-standard';
  render();
  if(next!==choice.value)note.textContent='No matching example in this family. Its standard settings are shown.';
 }
 const previousChoices=new Map();
 function setFocus(){
  const previous=byId.get(choice.value);
  if(previous){
   const key=Object.keys(views).find(name=>Object.hasOwn(views[name][1],previous.group));
   previousChoices.set(key,previous);
  }
  const [,options,family,heading]=views[focus.value];
  group.parentElement.firstChild.textContent=family;
  choice.parentElement.firstChild.textContent=heading;
  check.textContent=focus.value==='limits'?'Verify pool offline':'Verify monitors offline';
  reset.textContent=focus.value==='rules'?'Preview alternative rule':'Preview alternative settings';
  group.replaceChildren(...Object.entries(options).map(([key,title])=>new Option(title,key)));
  const remembered=previousChoices.get(focus.value);
  if(remembered)group.value=remembered.group;
  populate(remembered?.id.slice(remembered.group.length+1));
 }
 focus.onchange=()=>{pending();setFocus()};
 group.onchange=()=>{
  pending();
  const previous=byId.get(choice.value);
  populate(previous.id.slice(previous.group.length+1));
 };
 profile.onchange=choice.onchange=()=>{pending();render()};
 reset.onclick=()=>{
  const target=candidate(current());
  if(!target)return;
  pending();group.value=target.group;populate(target.id.slice(target.group.length+1));
  note.textContent='Only the preview changed to “'+target.label+'”. Verify this example separately to replace the editor contents.';
 };
 check.onclick=async()=>{
  if(check.disabled)return;
  const row=current();check.disabled=true;
  try{await apply(row.profile,row.base,row.text)}
  catch{error.textContent='Unable to verify these pool settings. Check the draft and retry.'}
  finally{check.disabled=false}
 };
 setFocus();
}
