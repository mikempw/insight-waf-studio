// Synthetic verify-merge examples. Check exact declarations and correction links with test/rc88-ltm-examples.test.mjs.
export const ltmExamples=Object.freeze([
 {
   "name": "Duplicate HTTPS destination",
   "explanation": "Both virtual servers listen on 198.51.100.91:443. Move qa_other to 198.51.100.92:443 so each listener has its own address.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\nltm virtual /Common/qa_other { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "9ac42544501c33eddbab8ee2742ea38286fc4ab2dec18a725972bd5121dd96aa",
   "status": "MCPD_REJECTED",
   "code": "01070333",
   "fixIndex": 1
 },
 {
   "name": "Distinct HTTPS destinations",
   "explanation": "qa_service and qa_other share a pool and port 443. Each virtual server listens on a different address.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\nltm virtual /Common/qa_other { destination /Common/198.51.100.92:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "66439b81a8aa1562e372e1c73b9c3d28ca4c01dba9f0406532fb3b98c807a962",
   "status": "ACCEPTED",
   "code": null,
   "fixIndex": null
 },
 {
   "name": "Duplicate node address",
   "explanation": "Both nodes use 192.0.2.81. Change qa_b to 192.0.2.82 to match its pool member.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.81 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "8964626b2888149f38322a23703f02295d7492018df321fba6df1efafc6fbf4f",
   "status": "MCPD_REJECTED",
   "code": "0107176c",
   "fixIndex": 3
 },
 {
   "name": "HTTPS pool with client and server SSL",
   "explanation": "Each node address matches its pool member. The virtual server uses clientssl for incoming connections and serverssl for connections to the pool.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "dc9ca803f1ba1b541b30955d761fd34ab3321746fb0a043dc55f9ff1d0574d4e",
   "status": "ACCEPTED",
   "code": null,
   "fixIndex": null
 },
 {
   "name": "Client SSL on the server side",
   "explanation": "The clientssl profile is assigned to the server side. Set its context to clientside and keep serverssl on the server side.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context serverside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "89cbca70197388f3e6723dccf174c14e1b9a53fe5e127e316e01b386b85a19a2",
   "status": "MCPD_REJECTED",
   "code": "01070734",
   "fixIndex": 3
 },
 {
   "name": "SNAT pool missing",
   "explanation": "The virtual server selects SNAT without naming a translation pool. Define qa_snat and reference it under source-address-translation.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type snat } }\n",
   "sha256": "c2c3997bc58e23aa2a002206624bee371a21edf93dfe1fe7aba1fdd254d3ccd5",
   "status": "MCPD_REJECTED",
   "code": "01071811",
   "fixIndex": 6
 },
 {
   "name": "SNAT with a translation pool",
   "explanation": "The virtual server references qa_snat, which supplies 192.0.2.101 and 192.0.2.102 for source address translation.",
   "text": "ltm snatpool /Common/qa_snat { members { 192.0.2.101 192.0.2.102 } }\nltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type snat pool /Common/qa_snat } }\n",
   "sha256": "223e309909e5090d4f9cfd168cd8cd9f0a8e1ed461b5d412f632aece3c6519e0",
   "status": "ACCEPTED",
   "code": null,
   "fixIndex": null
 },
 {
   "name": "Pool member ratio of 0",
   "explanation": "The ratio for qa_a:8443 is below the minimum. Change it from 0 to 1.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { ratio 0 address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "61b1ce3f416ae213815fd8d904fa625509f2476b62c1feaedc8a219857c6edaf",
   "status": "MCPD_REJECTED",
   "code": "01070712",
   "fixIndex": 8
 },
 {
   "name": "Pool member ratio of 1",
   "explanation": "The ratio for qa_a:8443 is set to the minimum accepted value of 1. The pool still uses round robin.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { ratio 1 address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "694fc37897c86a2ffb43892cefc3937b5bbd64cdadf8a689b308d42645ff80d8",
   "status": "ACCEPTED",
   "code": null,
   "fixIndex": null
 },
 {
   "name": "Pool member ratio of 65536",
   "explanation": "The ratio for qa_a:8443 exceeds the maximum. Reduce it from 65536 to 65535.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { ratio 65536 address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "d9af919ce08e0b82ad52f4d377e43ee67fa83fb34b34c943916bd636b20fd06b",
   "status": "MCPD_REJECTED",
   "code": "01070712",
   "fixIndex": 10
 },
 {
   "name": "Pool member ratio of 65535",
   "explanation": "The ratio for qa_a:8443 is set to the maximum accepted value of 65535. The pool still uses round robin.",
   "text": "ltm node /Common/qa_a { address 192.0.2.81 }\nltm node /Common/qa_b { address 192.0.2.82 }\nltm pool /Common/qa_pool { members { /Common/qa_a:8443 { ratio 65535 address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }\nltm virtual /Common/qa_service { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_pool profiles { /Common/tcp { } /Common/http { } /Common/clientssl { context clientside } /Common/serverssl { context serverside } } persist { /Common/cookie { default yes } } source-address-translation { type automap } }\n",
   "sha256": "bb2864c5118036fcba55878692da91b2396d06f9f92a47c3ab97fdea97673e08",
   "status": "ACCEPTED",
   "code": null,
   "fixIndex": null
 }
].map(Object.freeze));
