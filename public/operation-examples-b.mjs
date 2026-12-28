// Synthetic, scoped listings for the offline exercise only. Independent
// examples do not represent an installed module set or an appliance receipt.
const levels=(...modules)=>modules.map(id=>'sys provision '+id+' { level nominal }\n').join('');
function example(module,task,before,after,prior){
 return Object.freeze({module,task,before,after,...(prior?{prior:Object.freeze(prior)}:{})});
}
const add=(module,task,before,objects,prior)=>example(module,task,before,before+objects,prior);
const ltm=levels('ltm'),asm=levels('asm','ltm'),afm=levels('afm','ltm'),dos=levels('dos','ltm');
const access=levels('apm','ltm')+'apm log-setting /Common/default-log-setting { }\n';
const pair='apm policy access-policy /Common/qa_access { type access-policy }\n'+
 'apm profile access /Common/qa_ap { access-policy /Common/qa_access log-settings { /Common/default-log-setting } }\n';
const address='security firewall address-list /Common/qa_addr { addresses { 192.0.2.17 } }\n';
const rules='security firewall rule-list /Common/qa_rules { rules { qa_allow { action accept ip-protocol tcp source { address-lists { /Common/qa_addr } } } } }\n';
const policy='security firewall policy /Common/qa_guard { rules { qa_filter { rule-list /Common/qa_rules } } }\n';
const addressStep=Object.freeze({module:'afm',task:'Address list',object:'/Common/qa_addr',value:'192.0.2.17'});
const rulesStep=Object.freeze({module:'afm',task:'Rule list',object:'/Common/qa_rules',value:'/Common/qa_addr'});
const protection='security dos profile /Common/qa_dos { description qa }\n';
const rule='ltm rule /Common/qa_rule { when HTTP_REQUEST { return } }\n';
const listener=ltm+rule+'ltm virtual /Common/qa_vip { destination /Common/192.0.2.80:80 ip-protocol tcp profiles { /Common/tcp { } /Common/http { } }';

export const examples=Object.freeze([
 add('swg','URL filter',levels('apm','asm','ltm','swg'),'apm url-filter /Common/qa_filter { description qa }\n'),
 add('fps','Protection profile',levels('apm','dos','fps','lc','ltm'),'security anti-fraud profile /Common/qa_fraud { description qa }\n'),
 add('pem','Enforcement policy',levels('ltm','pem'),
  'pem policy /Common/qa_subscriber { status enabled rules { qa_gate { precedence 10 gate-status enabled } } }\n'),
 add('cgnat','LSN pool',levels('cgnat','ltm'),'ltm lsn-pool /Common/qa_lsn { members { 192.0.2.0/28 } }\n'),
 add('cgnat','Translation settings',levels('cgnat','ltm'),
  'ltm lsn-pool /Common/qa_lsn { mode napt members { 192.0.2.0/28 } translation-port-range 4000-5000 client-connection-limit 100 }\n'),
 // Both review-only forms require the pair in readback. Their combined
 // inverse remains blocked by the observed 01070295 rejection.
 add('apm','Access policy',access,pair),
 add('apm','Access profile',access,pair),
 add('afm','Address list',afm,address),
 add('afm','Rule list',afm,address+rules,[addressStep]),
 add('afm','Firewall policy',afm,address+rules+policy,[addressStep,rulesStep]),
 add('afm','DoS profile',dos,protection),
 add('avr','Analytics profile',levels('avr','ltm')+'ltm profile analytics /Common/analytics { }\n',
  'ltm profile analytics /Common/qa_avr { defaults-from /Common/analytics }\n'),
 add('security','Logging profile',asm,'security log profile /Common/qa_log { description qa }\n'),
 add('ltm','iRule',ltm,rule),
 add('irules','Rule reference',ltm,rule),
 example('irules','Rule attachment',listener+' }\n',listener+' rules { /Common/qa_rule } }\n'),
 add('urldb','Category',asm,'sys url-db url-category /Common/qa_category { display-name qa }\n'),
 add('security','DoS protection',dos,protection)
]);
