// Fixed isolated lab only. Provisioning and listeners require the existing
// two-network harness. Monitor the actual service port, never a fallback IP.
import {dnsStages,dnsUndo} from './rc29-dns-lab.mjs';

export const stages=Object.freeze([
 'create gtm datacenter /Common/qa_east',
 'create gtm datacenter /Common/qa_west',
 'create gtm server /Common/qa_prober datacenter /Common/qa_east product bigip devices add { qa_prober_device { addresses add { 198.18.78.1 } } } virtual-server-discovery disabled',
 'create gtm monitor tcp /Common/qa_tcp defaults-from /Common/tcp interval 5 timeout 16',
 'create gtm server /Common/qa_east_host datacenter /Common/qa_east product generic-host devices add { qa_east_device { addresses add { 198.18.78.4 } } } virtual-servers add { east_service { destination 198.18.78.4:8443 monitor /Common/qa_tcp } }',
 'create gtm server /Common/qa_west_host datacenter /Common/qa_west product generic-host devices add { qa_west_device { addresses add { 198.18.78.5 } } } virtual-servers add { west_service { destination 198.18.78.5:8443 monitor /Common/qa_tcp } }',
 'create gtm pool a /Common/qa_dnspool load-balancing-mode global-availability alternate-mode none fallback-mode none ttl 5 members add { /Common/qa_east_host:east_service { member-order 0 } /Common/qa_west_host:west_service { member-order 1 } }',
 dnsStages[1],
 ...dnsStages.slice(2)
]);

export const undo=Object.freeze([
 ...dnsUndo,
 'delete gtm server /Common/qa_west_host',
 'delete gtm server /Common/qa_east_host',
 'delete gtm monitor tcp /Common/qa_tcp',
 'delete gtm server /Common/qa_prober',
 'delete gtm datacenter /Common/qa_west',
 'delete gtm datacenter /Common/qa_east'
]);
