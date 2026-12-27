// Fixed trial against the existing dual-network priority service. Both new
// VLANs leave their tags to TMOS and have no data interface assignments.
export const networkBatches=Object.freeze([[
 'create net vlan /Common/studio_trial_transit mtu 1492',
 'create net vlan /Common/studio_trial_auto',
 'create net self /Common/studio_trial_self address 192.0.2.129/29 vlan /Common/studio_trial_transit allow-service none',
 'create net route /Common/studio_trial_route network 203.0.113.0/24 gw 192.0.2.130',
 'create net route-domain /Common/studio_trial_rd id 241'
].join('\n')]);

// Empty baseline only. Never run while the priority service owns 1.1.
export const interfaceBatch='create net vlan /Common/studio_trial_interface interfaces add { 1.1 { untagged } }';
