import {check} from './policy.mjs';

// Build a fresh registration from the shipped, non-secret example. Nothing is
// sent back to Studio. Deployment credentials and trust roots stay mounted.
const pages=[
  ['Capture source','Choose the BIG-IP and virtual server that receive the traffic you want to capture. To create an inactive policy, close this window and choose Create a policy.',[
    ['src','Management IPv4','ip'],['srcDNS','Management TLS name','dns'],
    ['virtual','Source virtual server','path'],['pool','Application pool','path'],
    ['sourceIP','Private encryptor IPv4','ip'],['sourceVlan','Internal VLAN','path','/Common/insight_internal'],
    ['sourceSelf','Internal self IP object','path','/Common/insight_internal_self'],
    ['pair','Active / standby pair with manual ConfigSync','check'],
    ['activeName','Active device object name','dns'],['peerName','Standby device object name','dns'],
    ['peerIP','Standby management IPv4','ip'],['peerDNS','Standby TLS name','dns'],
    ['group','Sync-failover group','path'],['trafficGroup','Application traffic group','path','/Common/traffic-group-1'],
    ['appVIP','Source application VIP address','ip'],
    ['exclusive','I reserved an exclusive change window. Nobody will sync or modify either member during capture.','check']]],
  ['Sandbox VE','Register a separate licensed, isolated VE. Studio can provision the replay objects after this configuration is installed.',[
    ['ve','VE management IPv4','ip'],['veDNS','VE management TLS name','dns'],['hostname','VE system hostname','dns'],
    ['vip','Replay VIP','ip'],['app','Application TLS host','dns'],['veVirtual','Replay virtual','path','/Common/application'],
    ['veIP','Evidence encryptor IPv4','ip'],['replayVlan','Replay VLAN','path','/Common/replay'],
    ['veVlan','VE internal VLAN','path','/Common/insight_internal'],['veSelf','VE internal self IP object','path','/Common/insight_internal_self']]],
  ['Controller network','Use private routes only. The advertised address receives mTLS on ports 6514 and 9444. Pin the outgoing address seen by the VE after any address translation.',[
    ['platform','Deployment','choice','Kubernetes'],['controller','Advertised IPv4','ip'],['worker','Worker egress IPv4','ip'],
    ['receiver','Receiver TLS name','dns'],['ui','Controller API TLS name','dns']]],
  ['Certificate mapping','Use SHA-256 fingerprints of the two client leaf certificates. Supply object names from BIG-IP. Never paste private keys or access tokens.',[
    ['capturePin','Source fingerprint','pin'],['vePin','Sandbox fingerprint','pin'],
    ['sourceCA','Source CA','path','/Common/insight-ca.crt'],['sourceCert','Capture certificate','path','/Common/insight-capture.crt'],
    ['sourceKey','Capture key object','path','/Common/insight-capture.key'],
    ['worker_ca','Worker CA','path','/Common/worker-ca.crt'],['vip_cert','VIP certificate','path','/Common/replay.crt'],
    ['vip_key','VIP key object','path','/Common/replay.key'],['controller_ca','Controller CA','path','/Common/receiver-ca.crt'],
    ['sandbox_cert','VE certificate','path','/Common/ve.crt'],['sandbox_key','VE key object','path','/Common/ve.key']]],
  ['Capture limits','Use exact public paths for the application host, one per line. Pin every attached source iRule as /Common/name followed by a space and its reviewed SHA-256 digest. Leave pins empty only when there are no attached rules.',[
    ['paths','Approved paths','lines'],['rules','Source rule pins','lines',''],
    ['peak','Peak requests per second','number'],['budget','Export ceiling (Mbps)','number','10'],
    ['sample','Maximum sample (%)','number','1'],['days','Approval duration (days)','number','1']]],
  ['Review registration','Confirm only checks you have independently completed. To prepare an inactive configuration, leave the checks clear.',[
    ['isolation','I verified the topology and blocked VE egress to real applications.','check'],
    ['privacy','I reviewed every route for privacy and stateless replay.','check'],
    ['cleanup','I rehearsed removal and recovery with these device accounts.','check']]]
];
const pairFields=new Set(['activeName','peerName','peerIP','peerDNS','group','trafficGroup','appVIP','exclusive']);
function validate(fields,v){
  for(const [key,label,type] of fields){
    if(!v.pair&&pairFields.has(key))continue;
    const value=v[key];
    if(type==='check'||key==='rules'&&!value)continue;
    check(typeof value==='string'&&value.length>0&&value===value.trim(),'Check '+label+'.');
    if(type==='ip'){
      const parts=value.split('.');
      check(parts.length===4&&parts.every(n=>/^(0|[1-9]\d{0,2})$/.test(n)&&Number(n)<256)&&
        +parts[0]>0&&+parts[0]!==127&&+parts[0]<224,'Use a unicast IPv4 address for '+label+'.');
    }
    if(type==='dns')check(value.length<=253&&value.split('.').every(s=>/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(s)),'Use a lowercase DNS name for '+label+'.');
    if(type==='path')check(/^\/Common\/[A-Za-z0-9_][A-Za-z0-9._-]{0,126}$/.test(value)&&!value.includes('..'),'Check the /Common/ path for '+label+'.');
    if(type==='pin')check(/^[a-f0-9]{64}$/.test(value),'Use a SHA-256 fingerprint for '+label+'.');
    if(type==='number'){
      const max={sample:100,days:30,budget:10000,peak:100000000}[key];
      check(/^[1-9]\d*$/.test(value)&&+value<=max&&!(key==='budget'&&+value<3),'Check '+label+' (whole numbers, '+(key==='budget'?3:1)+'–'+max+').');
    }
    if(type==='choice')check(['Kubernetes','Linux host'].includes(value),'Choose the controller platform.');
  }
}
export function registration(template,v,owner,now=Date.now()){
  for(const [,,fields] of pages)validate(fields,v);
  check(/^[0-9a-f]{32}$/.test(owner),'Invalid owner.');
  const ips=[v.src,v.ve,v.vip,v.sourceIP,v.veIP,v.controller];
  if(v.pair)ips.push(v.peerIP,v.appVIP);
  check(new Set(ips).size===ips.length&&!ips.filter(x=>x!==v.controller).includes(v.worker),'Use separate management, internal, replay and controller addresses.');
  check(v.replayVlan!==v.veVlan&&v.capturePin!==v.vePin,'Use separate VLANs and separate client certificates.');
  const paths=v.paths.split('\n');
  check(paths.length<=1000&&new Set(paths).size===paths.length&&paths.every(p=>/^\/[a-zA-Z0-9_./~-]*$/.test(p)&&!p.includes('..')&&!p.includes('//')),'Use unique exact paths beginning with / and no query strings.');
  const pins={};
  for(const row of v.rules?v.rules.split('\n'):[]){
    const [key,pin,...extra]=row.trim().split(/\s+/);
    check(/^\/Common\/[\w.-]+$/.test(key)&&!key.includes('..')&&/^[a-f0-9]{64}$/.test(pin)&&!extra.length&&!pins[key],'Check each rule name and its lowercase digest.');
    pins[key]=pin;
  }
  const c=structuredClone(template),p=c.production,d=c.sandbox,a=c.safety;
  delete p.pair;
  if(v.pair){
    check(v.activeName!==v.peerName&&v.srcDNS!==v.peerDNS&&v.trafficGroup!=='/Common/traffic-group-local-only','Use distinct peers and a floating traffic group.');
    p.pair={active:v.activeName,standby:v.peerName,group:v.group,traffic_group:v.trafficGroup,address:v.appVIP,exclusive_window:v.exclusive===true,
      peer:{target:{...p.management.target,ip:v.peerIP,tls_name:v.peerDNS},token_env:'INSIGHT_PEER_TOKEN'}};
  }
  const approved=[v.isolation,v.privacy,v.cleanup].every(x=>x===true)&&(!v.pair||v.exclusive===true);
  c.guided_replay=approved;
  c.ui_bind=v.platform==='Kubernetes'?'0.0.0.0':v.controller;
  c.bind_ip=v.controller;c.listen_ip=c.ui_bind;c.worker_ip=v.worker;
  c.simulators=[{backend:'app',port:9444}];
  c.certificate_peers={[v.capturePin]:{role:'capture'},[v.vePin]:{role:'sandbox'}};
  Object.assign(p.management.target,{ip:v.src,tls_name:v.srcDNS});
  Object.assign(p,{owner_id:owner,virtual:v.virtual,topology_reviewed:approved,
    internal_ip:v.sourceIP,internal_virtual_address:'/Common/'+v.sourceIP,internal_vlan:v.sourceVlan,internal_self:v.sourceSelf,
    collector_ip:v.controller,collector_name:v.receiver,client_cert_object:v.sourceCert,client_key_object:v.sourceKey,ca_object:v.sourceCA,sample_percent:+v.sample});
  const routes=paths.map(path=>v.app+'|'+path);
  Object.assign(p.capture,{allow:routes,pools:{[v.pool]:'app'},route_tags:{}});
  Object.assign(d.management.target,{ip:v.ve,tls_name:v.veDNS});
  Object.assign(d.management,{snapshot_fields:{},editable_fields:{},apply_policy_full_paths:[]});
  d.stateless_reviewed=approved;
  Object.assign(d.target,{ip:v.vip,tls_name:v.app});
  Object.assign(d.provisioning,{enabled:true,hostname:v.hostname,replay_vlan:v.replayVlan,internal_vlan:v.veVlan,
    internal_self:v.veSelf,internal_ip:v.veIP,controller_tls_name:v.receiver});
  for(const key of ['worker_ca','vip_cert','vip_key','controller_ca','sandbox_cert','sandbox_key'])d.provisioning[key]=v[key];
  c.ingestion.sandbox_virtual=v.veVirtual;
  Object.assign(a,{peak_rps:+v.peak,max_export_mbps:+v.budget,source_rules:pins,public_routes:approved?routes:[],
    cleanup_rehearsed:approved,egress_reviewed:approved,review_until_epoch:approved?Math.floor(now/1000)+86400*Number(v.days):0});
  return c;
}

export function firstRun({$,el,api,secured,download}){
  const dialog=$('setupDialog'),body=$('setupBody'),actions=$('setupActions'),error=$('setupError');
  let generation=0,values={},owner='',status;
  function reset(){generation++;status=null;values={};owner='';body.replaceChildren();actions.replaceChildren();error.textContent=''}
  function clear(){dialog.close();reset()}
  function button(text,fn,primary=false){
    const b=el('button',text);if(primary)b.className='primary';
    b.onclick=()=>{error.textContent='';try{fn()}catch(e){error.textContent=e.message;error.scrollIntoView({block:'nearest'})}};
    actions.append(b);
  }
  function page(step,title,help){
    $('setupStep').textContent=step;$('setupTitle').textContent=title;
    body.replaceChildren(el('p',help));actions.replaceChildren();error.textContent='';
    $('setupTitle').focus();dialog.scrollTop=0;
  }
  function show(i){
    const [title,help,fields]=pages[i];
    page('LIVE TRAFFIC REPLAY · '+(i+1)+' / '+pages.length,title,help);
    if(i===5){
      if(values.pair)body.append(el('p',values.activeName+' → '+values.peerName+' · '+values.group+' · '+values.trafficGroup+' · Manual sync only. Mount the separate peer.token read credential.'));
      for(const row of [values.srcDNS+' → '+values.hostname,values.virtual+' → '+values.veVirtual,
        'Controller https://'+values.ui+':8443 · '+values.controller+' · worker '+values.worker,
        values.paths.split('\n').map(p=>values.app+p).join(', '),values.peak+' peak requests/s · '+values.sample+'% maximum · '+values.budget+' Mbps'])body.append(el('p',row));
    }
    const grid=el('div');grid.className='two';body.append(grid);
    for(const [key,label,type,initial=''] of fields){
      const l=el('label',label),input=el(type==='choice'?'select':type==='lines'?'textarea':'input');
      input.id='setup-'+key;input.autocomplete='off';
      if(type==='choice')for(const n of ['Kubernetes','Linux host'])input.add(new Option(n,n));
      if(type==='number')input.type='number';
      if(type==='lines')input.rows=4;
      if(type==='check'){
        l.className='attest';input.type='checkbox';input.checked=!!values[key];l.prepend(input);
      }else{
        if(!Object.hasOwn(values,key))values[key]=initial;
        input.value=values[key];l.append(input);
      }
      input.oninput=()=>{
        values[key]=type==='check'?input.checked:type==='pin'?input.value.replace(/:/g,'').trim().toLowerCase():input.value.trim();
        if(type!=='check'||key==='pair')values.privacy=values.cleanup=values.isolation=values.exclusive=false;
        if(key==='pair')show(0);
        else if(type!=='check'&&$('setup-exclusive'))$('setup-exclusive').checked=false;
      };
      if(pairFields.has(key))l.hidden=!values.pair;
      grid.append(l);
    }
    button('Back',()=>i?show(i-1):overview());
    button(i===5?'Generate configuration':'Continue',()=>{
      validate(fields,values);
      if(i<4)return show(i+1);
      const cfg=registration(status.template,values,owner);
      if(i===4)return show(5);
      page('INSTALLATION','Install Replay configuration',cfg.guided_replay?'Approvals recorded. Device preflight is still required.':'Capture is disabled. Complete all reviews before enabling guided capture.');
      body.append(el('p','For a new controller only. Save live.config.json privately. Keep the same owner and working configuration on upgrade.'),
        el('p','Mount the certificates and separate tokens listed in the setup guide. Configure Studio to reach https://'+values.ui+':8443, then reopen setup to check connectivity.'),
        el('pre',values.platform==='Kubernetes'?'kubectl create secret generic replay-bootstrap --from-file=live.config.json -n insight':'insight-replay serve /var/lib/insight/live.config.json'));
      const details=el('details');details.append(el('summary','Review generated settings'),el('pre',JSON.stringify(cfg,null,2)));body.append(details);
      button('Back',()=>show(5));button('Download live.config.json',()=>download('live.config.json',JSON.stringify(cfg,null,2)+'\n'),true);
    },true);
  }
  function overview(){
    page('LIVE TRAFFIC REPLAY','Set up live traffic replay','Use this setup to capture traffic from a virtual server and replay it on an isolated VE. You can create and deploy inactive policies without these steps.');
    const s=status;
    const advice={missing:'Configure the Replay endpoint, CA and token mount.',unavailable:'Check the endpoint, TLS identity, CA and mounted operator token.',recovery:'Use Replay status and recovery before continuing.',busy:'Check the current job in Replay status.',connected:'HTTPS and controller authentication succeeded.'};
    for(const [title,detail] of [
      ['Studio',s.auth+' access · '+(s.healthy?'storage healthy':'inspect storage before proceeding')],
      ['1 · Source BIG-IP',s.devices+' saved · '+(s.restricted?'Approved hosts appear as suggestions when connecting.':'Configure a management allowlist before shared use.')],
      ['2 · Replay controller',advice[s.controllerState]],['3 · Sandbox VE',s.provision?'Review the registered VE before creating objects.':'VE provisioning is disabled. Check the deployment settings.'],
      ['4 · Guided replay',s.guided?'Check readiness in Test before each capture.':'Enable guided replay after verifying isolation.']]){
      const row=el('div');row.className='setupRow';row.append(el('b',title),el('p',detail));body.append(row);
    }
    const jump=id=>()=>{clear();$(id).click()};
    button('Manage BIG-IP policies',jump('chooseDevice'));
    button('Configure replay controller',()=>show(0),s.controllerState==='missing');
    if(s.controllerState==='connected'&&s.provision)button('Set up sandbox VE',jump('veStart'),true);
    if(['busy','recovery'].includes(s.controllerState))button('Check recovery',jump('checkRecovery'));
    button('Recheck',start);
  }
  async function start(){
    reset();const id=generation;
    owner=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');
    if(!dialog.open)dialog.showModal();
    page('LIVE TRAFFIC REPLAY','Checking Studio','Reading configuration and controller status…');
    try{const result=await api('setup/status');if(id===generation){status=result;overview()}}
    catch(e){if(id===generation)error.textContent=e.message}
  }
  $('setupStart').onclick=()=>secured(start);$('setupClose').onclick=clear;
  dialog.oncancel=reset;
  return {clear};
}
