// Selected historical examples for planning. Never use this table as a
// verification result, an input to authorization or an executable adapter.
// Keep the large qualification corpus out of the wizard's startup path.
const records = new Map();
const standard = 'asm,ltm';
const fixture = (source,modules,description,status='ACCEPTED') => ({source,modules,description,status});
const base = (i,description) => fixture('ve-verdicts #'+i,standard,description);
const enabled = (i,modules,description) => fixture('ve-enabled #'+i,modules,description);
const rule = fixture('rc29-historical #1',standard,'an HTTP rule attached to a virtual server with TCP and HTTP profiles');
const access = fixture('rc29-access #0','apm,ltm','an access policy and profile bound to a TLS listener with cookie persistence');
const firewall = fixture('rc30-afm-retests #0','afm,asm,gtm,ltm','a detached TCP drop rule list linked to a firewall policy');
const analytics = fixture('rc29-historical #2',standard,'TCP telemetry export with a destination and port');
const dos = enabled(18,'asm,dos,ltm','a DoS profile with a description only');
const sslo = enabled(25,'asm,ltm,sslo','the nominal SSLO provisioning declaration on an already provisioned VE');
const napt = fixture('rc29-provisioned #0','asm,avr,cgnat,ltm,pem,sslo','an LSN pool with NAPT mode, translation ports and a client connection limit');
const link = fixture('rc41-link #0','asm,lc,ltm','a link with a data center and router address');
const ilx = fixture('ve-enabled #28','asm,ilx,ltm','The workspace trial was inconclusive. A workspace persisted after discard.','INCONCLUSIVE');
const ha = fixture('rc52-live.json / ha','ltm','Five of 32 probes failed during peer pause. Both roles reported active on resume.','HOLD');

function add(module,task,next,example=null,scope=example?'fixture':'missing'){
 const key=module+'/'+task;
 if(records.has(key))throw Error('Duplicate historical task');
 const {source=null,modules=null,status='MISSING',description}=example||{};
 let summary='No matching lab result is linked to this task.';
 if(example){
   const result=status==='ACCEPTED'?'The VE accepted '+description+'.':description;
   const label=scope==='related'?'Related historical example':'Historical lab record';
   summary=label+' '+source+' on TMOS 17.5.1.6 build 0.0.25 ('+modules+'). '+result+' This draft remains unverified.';
 }
 records.set(key,Object.freeze({source,modules,status,scope,summary,next}));
}

add('ltm','TLS profile','Check the client and server sides separately. Verify the certificate chain, SNI and an actual handshake.',base(4,'a client SSL profile inheriting the built-in parent'),'related');
add('ltm','iRule','Check event order and profile dependencies, then replay traffic on an isolated listener.',rule);
add('asm','Policy attachment','Verify the active policy revision, listener binding and previous attachment before changing enforcement.',fixture('ltm-web #0',standard,'an ASM policy binding with a listener rule'));
add('asm','Signature settings','Compare the signature set versions, staging overrides and false positives against a saved policy revision.');
add('apm','Access profile','Check the policy link, logging settings and sign-in and sign-out behavior.',access);
add('apm','Access policy','Test each branch, including denial and timeout, and preserve the previous policy revision.',access);
add('apm','AAA server','Use an isolated test directory. Verify the bind, failover and recovery without putting credentials in this plan.',fixture('rc29-apm-controls #10','apm,ltm','an LDAP declaration with a temporary bind value and pool use disabled'));
add('apm','Per-request policy','Verify the parent access session, subroutine outcomes and request-level denial behavior.');

add('gtm','Wide IP','Verify record type, pool membership and DNS responses during a pool outage.',enabled(12,'asm,gtm,ltm','an A wide IP referencing a declared A pool'));
add('gtm','DNS pool','Check member availability and fallback behavior with real DNS queries.',enabled(10,'asm,gtm,ltm','a round-robin A pool'));
add('gtm','Data center','Verify server links, prober selection and failover to another site.',enabled(9,'asm,gtm,ltm','a data center with a description'));
add('gtm','DNS listener','Test TCP and UDP queries on the intended address. Confirm that undo restores the previous listeners.',fixture('rc29-dns #4','asm,gtm,ltm','The listener merge syntax was rejected. The replacement listener transaction was validated and discarded.','SYNTAX_REJECTED'));
add('afm','Firewall policy','Inspect rule order and test allow and deny traffic before enforcing on a listener.',firewall);
add('afm','Rule list','Check rule placement, direction and the parent policy before attachment.',firewall);
add('afm','Address list','Check all referenced address families and remove referencing rules before deleting a list.',fixture('ve-enabled #0','afm,asm,ltm','The address-list merge syntax was rejected. A replacement transaction with explicit rule placement was validated and discarded.','SYNTAX_REJECTED'));
add('afm','DoS profile','Verify AFM attachment and thresholds separately. This example used DoS provisioning.',dos,'related');
// The RC.81 browser matrix includes this task through provisioning discovery.
add('dos','Configuration change','Confirm the module is provisioned and identify a concrete profile before testing traffic.',dos,'related');
add('net','VLAN','Check interface membership, tag availability and the separate rollback required for explicit tags.',base(2,'a VLAN declaration with tag 301'));
add('net','Route domain','Check the ID, parent, VLAN membership and overlapping addresses in each routing table.');
add('net','Static route','Verify the destination prefix, reachable next hop and reverse traffic from the selected route domain.');

add('sys','DNS resolvers','Confirm which resolvers are approved and test both lookup and management reachability before changing them.');
add('sys','NTP','Check server reachability, clock offset and the original server list.',base(10,'an NTP server declaration using a test host name'));
add('sys','Logging','Check the destination, transport and delivery of a test event. Preserve the previous log routes.');
add('sys','Provisioning','Check licensing, resource allocation and the first-use recovery plan for each module.',sslo,'related');
add('sys','Management settings','Verify an independent recovery console and the return route before changing management access.');
add('cm','Device group','Verify trust, membership and sync direction on every peer.',base(11,'a sync-only group declaration without member devices'));
add('cm','Traffic group','Verify floating addresses, ownership and failback independently of device group membership.');
add('cm','Config sync','Compare unsaved changes and identify the authoritative peer before syncing. Check both peers after restoration.',ha,'related');
add('cm','Failover','Resolve dual-active behavior, then measure established sessions and new connections during loss and rejoin.',ha);
add('auth','User role','Test least privilege and role revocation with a separate recovery administrator.');
add('auth','Authentication provider','Test provider failure, fallback access and role mapping with a separate recovery administrator.');
add('auth','Partition','Check route-domain defaults, folder ownership and cross-partition references.',base(13,'a tenant partition declaration with a description'));

add('sslo','Topology','Validate interception boundaries and preserve a restorable topology export before first use.',sslo,'related');
add('sslo','Service chain','Test each inspection service, service order and fail-open or fail-closed behavior.',sslo,'related');
add('sslo','Security policy','Check bypass rules and certificate handling on the intended topology.',sslo,'related');
add('pem','Enforcement policy','Verify the subscriber match and gate behavior with a test session.',fixture('rc29-provisioned #1','asm,avr,cgnat,ltm,pem,sslo','an enabled PEM policy with a gate rule'));
add('pem','Subscriber profile','Check subscriber identification, session lifetime and the fallback policy.');
add('cgnat','LSN pool','Check address and port capacity and verify reverse translation before draining sessions.',napt);
add('cgnat','Translation settings','Test port exhaustion, mapping lifetime and recovery of active translations.',napt);
add('avr','Analytics profile','Check the collection scope and confirm actual report delivery.',enabled(26,'asm,avr,ltm','an analytics profile inheriting the default profile'));
add('avr','Reporting settings','Verify sampling, retention and access to the reporting destination.');
add('irules','Rule reference','Resolve the literal rule path and all referenced objects on the target.',rule);
add('irules','Rule attachment','Confirm the event profiles, rule order and behavior under actual requests.',rule);
add('ilx','Workspace','Keep replay disabled. Inventory the workspace and verify archive restoration separately.',ilx);
add('ilx','Plugin','Keep workspace replay disabled. Check the plugin package and its workspace recovery path separately.',ilx,'related');
add('lc','Link','Check gateway reachability and monitor behavior from each site.',link);
add('lc','Inbound load balancing','Test inbound selection and withdrawal after a link failure.',link,'related');
add('swg','Access profile','Verify SWG licensing, profile attachment and authentication behavior under the intended provisioning.');
add('swg','URL filter','Check category matching and fallback actions with the intended URL database configuration.',enabled(21,'asm,ltm,swg','a URL filter with a description only'));
add('urldb','Category','Test category overrides and verify how existing filter policies consume them.',enabled(23,'asm,ltm,urldb','a custom category with a display name'));
add('urldb','Database settings','Check feed access, database freshness and a restorable prior version.',fixture('rc29-provisioned #9','asm,ltm,urldb','a disabled URL database download schedule'),'related');
add('fps','Protection profile','Check listener attachment and test detection and exclusions separately.',enabled(17,'asm,fps,ltm','an anti-fraud profile with a description only'));
add('fps','Alert settings','Confirm event routing and access to a redacted test alert.');
for(const task of ['Guest','Resource allocation'])
 add('vcmp',task,'Use a compatible vCMP host to test capacity, placement and guest recovery. VEs cannot establish hardware behavior.',base(58,'a guest declaration with cores per slot. No guest was created'),'related');
add('security','Logging profile','Send a test event and confirm destination, format and retention.',base(19,'a security logging profile with a description only'));
add('security','Bot defense','Check browser challenges, API exclusions and false positives on controlled traffic.');
add('security','DoS protection','Test the intended thresholds and confirm application availability before and after recovery.',dos,'related');
add('analytics','Statistics','Define the required counters and compare samples over a known traffic interval.');
add('analytics','Telemetry export','Verify destination delivery. Restoring defaults after first use can leave residual configuration.',analytics);
add('ltm-dns','DNS profile','Verify the parent, listener attachment and both TCP and UDP responses.',fixture('rc29-dns-ltm #0','asm,gtm,ltm','a DNS profile inheriting the default parent'));
add('ltm-dns','Cache','Test cache hit, expiry and invalidation behavior with a controlled zone.');
add('ltm-dns','Resolver','Verify forwarding zones, egress routes and responses during an upstream outage.');
add('sys-file','Certificate reference','Verify key pairing, expiry and chain trust without pasting private material.',base(21,'a client SSL profile referencing the built-in certificate and key'));
add('sys-file','Chain reference','Verify the intermediate order and trust path with an actual client handshake.');
add('app','Application service','Verify service ownership and preserve each managed object before changing the service.',base(18,'an application service with no template'));
add('app','Template','Check template version, required variables and the complete generated object diff.');

export function taskEvidence(module,task){
 if(typeof module!=='string'||typeof task!=='string'||module.includes('/'))return null;
 return records.get(module+'/'+task)??null;
}
