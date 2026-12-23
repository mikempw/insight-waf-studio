// Reserved benchmarking addresses on a VLAN with no physical members.
import {createHash} from 'node:crypto';
const sha=s=>createHash('sha256').update(s).digest('hex');
import {buildNetwork} from './rc29-topology.mjs';
export const {networkCases,networkDigest}=buildNetwork(sha);

// The transaction has no commit operation. It exercises the same isolated topology.
export const isolated=Object.freeze([
 'create net vlan /Common/qa_isolated tag 3290',
 'create net self /Common/qa_local address 198.18.77.1/29 vlan /Common/qa_isolated allow-service none',
 'create ltm node /Common/qa_backend_a address 198.18.77.2',
 'create ltm node /Common/qa_backend_b address 198.18.77.3',
 'create ltm pool /Common/qa_origin members add { /Common/qa_backend_a:8443 /Common/qa_backend_b:8443 } monitor /Common/https',
 'create ltm virtual /Common/qa_vip destination /Common/198.18.77.4:443 source 198.18.77.0/29 ip-protocol tcp pool /Common/qa_origin profiles add { /Common/tcp { context all } /Common/http { context all } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } source-address-translation { type automap } vlans add { /Common/qa_isolated } vlans-enabled'
]);
export const recovery=Object.freeze([
 'delete ltm virtual /Common/qa_vip',
 'delete ltm pool /Common/qa_origin',
 'delete ltm node /Common/qa_backend_a',
 'delete ltm node /Common/qa_backend_b',
 'delete net self /Common/qa_local',
 'delete net vlan /Common/qa_isolated'
]);

// Independent validation on each standalone VE only. Never install on both.
export const dual=Object.freeze([
 'create net vlan /Common/qa_client tag 3290 interfaces add { 1.1 { untagged } }',
 'create net vlan /Common/qa_server tag 3291 interfaces add { 1.2 { untagged } }',
 'create net self /Common/qa_front address 198.18.77.1/29 vlan /Common/qa_client allow-service none',
 'create net self /Common/qa_back address 198.18.78.1/29 vlan /Common/qa_server allow-service none',
 'create ltm node /Common/qa_backend_a address 198.18.78.4',
 'create ltm node /Common/qa_backend_b address 198.18.78.5',
 'create ltm pool /Common/qa_origin members add { /Common/qa_backend_a:8443 /Common/qa_backend_b:8443 } monitor /Common/http',
 'create ltm virtual /Common/qa_vip destination /Common/198.18.77.3:80 source 198.18.77.0/29 ip-protocol tcp pool /Common/qa_origin profiles add { /Common/tcp { context all } /Common/http { context all } } source-address-translation { type automap } vlans add { /Common/qa_client } vlans-enabled'
]);
export const dualUndo=Object.freeze([
 ...recovery.slice(0,4),
 'delete net self /Common/qa_back',
 'delete net self /Common/qa_front',
 'delete net vlan /Common/qa_client',
 'delete net vlan /Common/qa_server'
]);

// Terminate client TLS on the VE and use HTTP on the isolated origin segment.
export const dualTls=Object.freeze([...dual.slice(0,-1),dual.at(-1)
 .replace('.3:80 ','.3:443 ')
 .replace('} source-address-translation','/Common/clientssl { context clientside } } persist replace-all-with { /Common/cookie { default yes } } source-address-translation')]);
