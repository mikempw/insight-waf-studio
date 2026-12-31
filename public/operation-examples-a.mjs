// Synthetic scoped listings for the offline exercise. These examples do not
// report device observations, availability of a namespace or live recovery.
const ltm='sys provision ltm { level nominal }\n';
const gtm=ltm+'sys provision gtm { level nominal }\n';
const dns=ltm+'ltm profile dns /Common/dns { defaults-from none }\n';
const pool='gtm pool a /Common/studio_dns_pool { load-balancing-mode fallback-ip fallback-ip 192.0.2.81 }\n';
const client=ltm+
 'ltm profile client-ssl /Common/clientssl { }\n'+
 'sys file ssl-cert /Common/ca-bundle.crt { }\n'+
 'sys file ssl-cert /Common/default.crt { }\n'+
 'sys file ssl-key /Common/default.key { }\n';

const create=(module,task,before,stanza)=>Object.freeze({module,task,before,after:before+stanza+'\n'});
const setting=(module,task,kind,prior,next)=>Object.freeze({
 module,task,before:kind+' { '+prior+' }\n',after:kind+' { '+next+' }\n'
});

export const examples=Object.freeze([
 create('ltm-dns','DNS profile',dns,
  'ltm profile dns /Common/studio_dns { defaults-from /Common/dns }'),
 create('ltm-dns','Cache',ltm,
  'ltm dns cache transparent /Common/studio_cache { description Regional }'),
 create('ltm-dns','Resolver',ltm,
  'ltm dns cache resolver /Common/studio_resolver { description Regional route-domain /Common/0 }'),
 create('gtm','DNS pool',gtm,pool.trimEnd()),
 create('gtm','Wide IP',gtm+pool,
  'gtm wideip a /Common/shop.example.invalid { pools { /Common/studio_dns_pool { order 0 } } }'),
 create('gtm','Data center',gtm,
  'gtm datacenter /Common/studio_east { description East }'),
 create('gtm','DNS listener',dns+'sys provision gtm { level nominal }\n'+
  'ltm profile udp /Common/udp { }\nnet vlan /Common/studio_client { tag 71 }\n',
  'gtm listener /Common/studio_dns_udp {\n'+
  '    address 192.0.2.53\n    port 53\n    ip-protocol udp\n'+
  '    profiles { /Common/dns { } /Common/udp { } }\n'+
  '    vlans { /Common/studio_client }\n    vlans-enabled\n}'),

 create('sys-file','Chain reference',client,
  'ltm profile client-ssl /Common/studio_chain {\n'+
  '    defaults-from /Common/clientssl\n    cert /Common/default.crt\n'+
  '    key /Common/default.key\n    chain /Common/ca-bundle.crt\n}'),
 create('auth','Partition',ltm+'auth partition Common { default-route-domain 0 }\n',
  'auth partition qa_studio { default-route-domain 0 }'),
 create('app','Application service',ltm+'sys provision apm { level nominal }\nsys provision asm { level nominal }\n',
  `sys application service Common/qa_app.app/qa_app {
    device-group none
    inherited-devicegroup true
    inherited-traffic-group true
    lists none
    metadata none
    strict-updates disabled
    tables none
    traffic-group Common/traffic-group-1
    variables none
}
sys folder Common/qa_app.app {
    app-service /Common/qa_app.app/qa_app
    device-group none
    inherited-devicegroup true
    inherited-traffic-group true
    traffic-group Common/traffic-group-1
}`),
 create('lc','Link',ltm+'sys provision lc { level nominal }\ngtm datacenter /Common/qa_dc { description qa }\n',
  'gtm link /Common/qa_link { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }'),
 create('cm','Traffic group',ltm,'cm traffic-group /Common/qa_group { description qa }'),
 create('cm','Device group',ltm,'cm device-group /Common/qa_group { type sync-only }'),

 setting('sys','NTP','sys ntp','servers none','servers { time.example.invalid }'),
 setting('sys','DNS resolvers','sys dns','name-servers { 192.0.2.19 }','name-servers { 192.0.2.18 }'),
 setting('sys','Logging','sys syslog','remote-servers none',
  'remote-servers { qa_studio { host 192.0.2.18 remote-port 514 } }'),
 setting('urldb','Database settings','sys url-db download-schedule urldb','status true','status false'),
 setting('analytics','Telemetry export','analytics global-settings',
  'offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0',
  'offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514')
]);
