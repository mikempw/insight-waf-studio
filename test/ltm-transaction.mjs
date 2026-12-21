// Fixed test only. No arbitrary command input or apply operation.
export const commands=Object.freeze([
 'create ltm node /Common/qa_a address 192.0.2.81',
 'create ltm node /Common/qa_b address 192.0.2.82',
 'create ltm pool /Common/qa_pool members add { /Common/qa_a:8443 /Common/qa_b:8443 } monitor /Common/https load-balancing-mode round-robin',
 'create ltm virtual /Common/qa_service destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles add { /Common/tcp { context all } /Common/http { context all } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist replace-all-with { /Common/cookie { default yes } } source-address-translation { type automap }'
]);
