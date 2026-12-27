// Fixed, synthetic lab names. Only the disposable retained listener receives
// the TLS attachment. The independent HTTP service probe remains unchanged.
export const profileBatch=[
 'create ltm profile client-ssl /Common/studio_trial_client defaults-from /Common/clientssl',
 'create ltm profile server-ssl /Common/studio_trial_server defaults-from /Common/serverssl',
 'create ltm profile client-ssl /Common/studio_trial_cert defaults-from /Common/clientssl cert /Common/default.crt key /Common/default.key',
 'create ltm virtual /Common/studio_trial_tls destination /Common/198.18.77.5:18082 ip-protocol tcp pool /Common/qa_origin profiles add { /Common/tcp { } /Common/studio_trial_client { context clientside } }'
].join('\n');
export const attachBatch='modify ltm virtual /Common/studio_trial_vip profiles add { /Common/clientssl { context clientside } }';
