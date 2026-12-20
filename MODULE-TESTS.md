# RC.28 module test record

December 20, 2026 · standalone BIG-IP VE · TMOS 17.5.1.6 build 0.0.25

All 26 catalog families and the discovered DoS entry were exercised in Chrome and probed on the appliance. This record distinguishes wizard behavior, object reads and transaction validation. Only LTM and ASM had nominal provisioning. No provisioning, running configuration, synchronization or failover changes were applied.

## Native transaction

The attended MCP test completed twice with CLEAN and unchanged pre/post fingerprints. It used one validation-only transaction containing nine commands covering all eight modeled wizard tasks. It created a node, two pools, a plain and a TLS virtual server referencing an existing client SSL profile, and a tagged VLAN in the transaction, then tested the connection limit, monitor and pool reassignment. TMSH confirmed each staged command. After validation, Studio discarded the transaction. The reverse script restored the offline model in six commands. Technical risk remained REVIEW.

This fixture requires an empty scoped LTM listing and no visible VLANs. It does not enable arbitrary network writes through the wizard. It does not demonstrate service traffic, certificate validity, apply, persistence, live rollback, peer sync or recovery after an outage.

## Module results

A dash means no separate provisioning row. Empty means a successful read returned no entries. Object and kind are read responses only. Syntax means this build rejected the specific TMSH query. HTTP 400 and 404 remain unresolved. None of these establishes entitlement. The SSLO read covers provisioning metadata only. The shared security query reported a deprecated property warning.

| Family | Provision | TMSH | Management GET | Additional evidence |
|---|---|---|---|---|
| LTM | nominal | Empty | Empty | Native transaction |
| ASM / Advanced WAF | nominal | Empty | Empty | Signature collection returned objects. Offline review detected disabled blocking and transparent mode |
| APM | none | Syntax | 404 | Held |
| DNS / GTM | none | Syntax | 404 | Held |
| AFM | none | Syntax | 400 | Held |
| Network | — | Empty | Empty | Tagged VLAN in attended native fixture |
| System | — | Objects | Kind | NTP read |
| HA / sync | — | Objects | Objects | Offline test detected sync drift. No live peer |
| Authentication | — | Objects | Kind | Authentication source read |
| SSLO | none | Objects | Kind | Provision entry only |
| PEM | none | Syntax | 404 | Held |
| CGNAT | none | Syntax | 400 | Held |
| AVR | none | Syntax | 400 | Held |
| SSL profiles | — | Objects | Objects | TLS virtual server with existing client profile validated |
| iRules | — | Objects | Objects | Offline static analysis flagged an unresolved reference |
| iRules LX | none | Syntax | 404 | Held |
| Link Controller | none | Syntax | 404 | Held |
| Secure Web Gateway | none | Syntax | 404 | Held |
| URL database | none | Objects | Objects | Metadata only |
| Fraud Protection | none | Syntax | 400 | Held |
| vCMP | — | Syntax | 404 | No guest qualification |
| Shared security | — | Warning | Objects | Log profile read |
| Analytics | — | Objects | Kind | Global settings read |
| LTM DNS | — | Objects | Objects | DNS profile read |
| Certificates | — | Objects | Objects | Certificate metadata only |
| Application services | — | Empty | Empty | No application objects |
| DoS (discovered) | none | Objects | Objects | Profile read only |

## Regression and reproduction

Chrome exercised 79 catalog tasks plus one discovered task. Eight exposed verification, 71 were held, and one offered the policy editor. The worker restored the complete fixture and rejected a missing-object operation after each possible nonempty prefix. A separate regression checks that a virtual server is created before reassignment even if the change was entered first.

With the locked Linux verifier installed per START-HERE.md, run from the checkout:

~~~sh
node --test test/*.test.mjs
node --test test/approval-integration.mjs test/module-integration.mjs
BROWSER=/path/to/chromium python3 test/unified.py
~~~

[Sanitized observations](test/rc28-module-observations.json) contain no device identity, credentials, licensing text or exported objects. The REST checks used [fixed routes](test/ve-rest-routes.json) with an independently verified leaf fingerprint. The signed-in browser appliance path was simulated separately.

For an authorized standalone lab only, use the attended MCP stdio harness in test/ve-protocol.mjs as described in RC28.md. The inspect-modules@HOST option exposes bigip_lab_module_reads. The validate-all-modeled@HOST option exposes bigip_lab_validate_all_modeled. Each takes an empty argument object. The separate read-only command is python test/ve-rest-reads.py HOST ACCOUNT SHA256_FINGERPRINT. Enter credentials at the hidden prompt. Never pass a password as an argument.

## Remaining qualification

Thirteen provisionable modules had level none and zero allocation. The standalone VE cannot demonstrate HA takeover or vCMP guest behavior. Reprovisioning has no independently qualified restore path in Studio. The remaining module workflows need scoped configuration adapters, baseline and inverse validation, and compatible provisioned appliances before they can receive native change verdicts.
