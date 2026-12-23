// Fixed standalone merge controls. Enabled levels must match the group exactly.
export const groups={
 services:{levels:['asm','avr','cgnat','ltm','pem','sslo'],inputs:{
   cgnat:'ltm lsn-pool /Common/qa_pool { mode napt members { 192.0.2.0/28 } translation-port-range 4000-5000 client-connection-limit 100 }',
   pem:'pem policy /Common/qa_subscriber { status enabled rules { qa_gate { precedence 10 gate-status enabled } } }',
   avr:'ltm profile analytics /Common/qa_stats { defaults-from /Common/analytics }',
   sslo:'sys provision sslo { level nominal }'
 }},
 edge:{levels:['apm','dos','fps','lc','ltm'],inputs:{
   fps:'security anti-fraud profile /Common/qa_fraud { description qa }',
   dos:'security dos profile /Common/qa_dos { description qa }',
   lc:'gtm datacenter /Common/qa_dc { description qa }\ngtm link /Common/qa_link { datacenter /Common/qa_dc router-addresses { 192.0.2.36 } }'
 }},
 filtering:{levels:['asm','ltm','swg'],inputs:{swg:'apm url-filter /Common/qa_filter { description qa }'}},
 categories:{levels:['asm','ltm','urldb'],inputs:{
   urldb:'sys url-db url-category /Common/qa_category { display-name qa }',
   schedule:'sys url-db download-schedule urldb { status false }'
 }}
};
