// Attended lab only. The second batch depends on the first. Restore it
// before removing the fixture, leaving the sentinel virtual untouched.
export const serviceBatch=[
 'create ltm node /Common/studio_trial_node address 192.0.2.167',
 'create ltm pool /Common/studio_trial_pool members add { /Common/studio_trial_node:18081 { } }',
 'create ltm virtual /Common/studio_trial_vip destination /Common/198.18.77.6:18081 ip-protocol tcp pool /Common/studio_trial_pool profiles add { /Common/tcp { } }'
].join('\n');
export const editBatch=[
 'modify ltm pool /Common/studio_trial_pool monitor /Common/tcp',
 'modify ltm node /Common/studio_trial_node connection-limit 100',
 'modify ltm virtual /Common/studio_trial_vip pool /Common/qa_origin'
].join('\n');
