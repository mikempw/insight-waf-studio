// Fixed declarations adapted from the RC.41 two-site topology. A DNS A
// record carries no port. The GTM monitor and the local HTTPS listener must
// be compared independently of any syntax or dependency observations.
function service(group){
 if(group==='dns')return [];
 const waf=group==='waf';
 const profiles='/Common/tcp { } /Common/http { } '+(waf?'/Common/websecurity { } ':'')+
  '/Common/clientssl { context clientside }';
 const rows=[
  'ltm node /Common/site91_node { address 192.0.2.111 }',
  'ltm pool /Common/site91_origin { members { /Common/site91_node:8080 { address 192.0.2.111 } } monitor /Common/http }'
 ];
 if(waf)rows.push(
  'asm policy /Common/site91_guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }',
  'ltm policy /Common/site91_front { controls { asm } requires { http } rules { protect { ordinal 0 actions { 0 { asm enable policy /Common/site91_guard } } } } strategy /Common/first-match }'
 );
 rows.push('ltm virtual /Common/site91_vip { destination /Common/198.51.100.111:443 ip-protocol tcp pool /Common/site91_origin profiles { '+
  profiles+' }'+(waf?' policies { /Common/site91_front { } }':'')+' }');
 return rows;
}

export function sitesExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[];
 for(const group of ['dns','ltm','waf']){
  const local=service(group);
  function add(key,label){
   const east='site91_east',west='site91_west';
   const dc='gtm datacenter /Common/';
   const probe='gtm monitor tcp /Common/site91_tcp { defaults-from /Common/tcp interval 5 timeout 16 }';
   const prober='gtm server /Common/site91_prober { datacenter /Common/site91_east product bigip devices { site91_prober_device { addresses { 198.51.100.110 } } } virtual-server-discovery disabled }';
   function host(site,ip,port){
    const address=ip+(key==='braced'?' { }':'');
    const monitor=key==='monitorless'?'':' monitor /Common/site91_tcp';
    const virtual=site===east&&key==='missing-virtual'?'':' virtual-servers { '+site+'_service { destination '+ip+':'+port+monitor+' } }';
    return 'gtm server /Common/'+site+'_host { datacenter /Common/'+site+
     ' product generic-host devices { '+site+'_device { addresses { '+address+' } } }'+virtual+' }';
   }
   const primary=host(east,key==='mismatch-address'?'198.51.100.113':'198.51.100.111',key==='mismatch-port'?8443:443);
   const secondary=host(west,'198.51.100.112',443);
   const westFirst=key==='west-first';
   const member=(site,order)=>'/Common/'+site+'_host:'+(key==='wrong-member'&&site===east?west:site)+'_service { member-order '+order+' }';
   const first=member(east,westFirst?1:0);
   const second=member(key==='duplicate-member'?east:west,westFirst||key==='duplicate-order'?0:1);
   const members=key==='east-only'?first:key==='reverse-members'?second+' '+first:first+' '+second;
   const pool='gtm pool a /Common/site91_pool { load-balancing-mode '+(key==='round-robin'?'round-robin':'global-availability')+
    ' alternate-mode none fallback-mode none ttl 5 members { '+members+' } }';
   const wide='gtm wideip a /Common/site91.example.invalid { pools { /Common/site91_pool { order 0 } } }';
   const parts=[
    ['dc',dc+east+' { }'],['west',dc+west+' { }'],['prober',key==='prober'?prober:null],
    ['monitor',probe],['server',primary],['secondary',secondary],['pool',pool],['wide',wide]
   ];
   const before=[],after=[];
   for(const [part,line] of parts){
    if(!line||key==='missing-'+part)continue;
    const late=key==='late-'+part||(key==='late-servers'&&['server','secondary'].includes(part));
    (late?after:before).push(line);
   }
   const text=[...local,...before,...after].join('\n')+'\n';
   rows.push(Object.freeze({id:group+'-'+key,group,label,text}));
  }
  add('standard','Two sites with east preferred');
  add('braced','Explicit device address settings');
  add('prober','Add a BIG-IP prober');
  add('east-only','Use only the east member');
  add('west-first','Prefer the west site');
  add('round-robin','Round-robin pool selection');
  add('reverse-members','Reverse declarations and keep preference');
  add('late-dc','Declare the east data center last');
  add('late-monitor','Declare the TCP monitor last');
  add('late-servers','Declare both servers after the pool');
  add('late-pool','Declare the pool after the Wide IP');
  add('missing-dc','Missing east data center');
  add('missing-monitor','Missing TCP monitor');
  add('missing-server','Missing east server');
  add('missing-virtual','Missing east virtual server');
  add('wrong-member','West virtual server on the east host');
  add('missing-pool','Missing Wide IP pool');
  add('duplicate-member','Repeated east member');
  add('duplicate-order','Equal member order');
  add('monitorless','No virtual server monitors');
  add('mismatch-address','Alternate east address');
  add('mismatch-port','Probe east on port 8443');
 }
 return Object.freeze(rows);
}
