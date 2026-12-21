# RC.28 module test record

December 20, 2026 · standalone BIG-IP VE · TMOS 17.5.1.6 build 0.0.25

All 26 catalog families and the discovered DoS entry were exercised in Chrome and probed on the appliance. This record distinguishes wizard behavior, object reads and transaction validation. At baseline only LTM and ASM had nominal provisioning. The later maintenance run changed provisioning temporarily and reloaded the saved configuration.

See the [LTM service qualification](LTM-TESTS.md) for the follow-up HTTPS transaction and 267 additional service and ASM merge cases.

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

## Provisioning and native merge follow-up

An attended sandbox MCP maintenance run temporarily enabled each of the 13 modules originally at none, one at a time, leaving ASM and LTM nominal. Before changing provisioning we saved a private UCS archive on the VE, checked its contents and modeled the inverse provisioning vector. We checked active state, MCP configuration load, TMM and allocation before testing. We restored the original levels after each test. TMSH retained explicit provisioning or folder metadata after disabling modules. The original pre-maintenance runtime fingerprint differed. After verifying and loading the saved configuration we established a repeatable post-reload reference. Each recorded cycle returned to that reference and matched 22 archived configuration files. The backup stays on the VE. This was disruptive lab maintenance. Studio does not expose provisioning or reload as deployment operations.

[Provisioned observations](test/ve-enabled.json) cover 30 synthetic verify-merge inputs. Thirteen were accepted, seven returned MCPD errors, seven returned syntax errors, two returned input errors and one was inconclusive. Each verification left the measured snapshot unchanged. The table reflects the tested subset in each nominal state.

| Module | Inventory | Accepted / attempted | Qualification limit |
|---|---|---:|---|
| AFM | Rule lists present, policies and address lists empty | 2 / 4 | Missing source list rejected |
| APM | Access profiles and policies present, LDAP empty | 0 / 5 | Bind and policy prerequisites rejected |
| GTM | Four empty collections | 3 / 5 | Pool plus Wide IP accepted, missing pool rejected |
| CGNAT | LSN pools empty | 1 / 2 | Plain CIDR accepted |
| PEM | Policies empty | 1 / 1 | Policy declaration only |
| FPS | Unconfirmed | 1 / 1 | Profile declaration only |
| DoS | Profiles present | 1 / 1 | Profile declaration only |
| Link Controller | Links empty | 0 / 2 | Required datacenter and router addresses |
| SWG | Unconfirmed | 1 / 1 | URL filter declaration only |
| URL Database | Objects present | 1 / 3 | Category needs display name |
| SSLO | Provisioning object present | 1 / 1 | Provisioning stanza only |
| AVR | Profiles present | 1 / 1 | Analytics profile only |
| iRules LX | Workspaces and plugins empty | 0 / 3 | Two syntax errors and an exception. Plugin case quarantined by digest |

The [fixed cases](test/ve-synthetic.json) contain invented names and documentation addresses. The [baseline evidence](test/ve-verdicts.json) records the observed native status, return code and any single recognized message ID per exact SHA-256 input, including one trailing LF. Null reserves the excluded iRules LX index. With only ASM and LTM nominal, 59 cases across 27 families produced 30 acceptances, 17 MCPD rejections, ten syntax errors and two input errors. All 29 comparable provisioned cases matched. The revised link with router addresses and the webtop with webtop-type were accepted at baseline only. The fresh capture took approximately 94 seconds after authentication. This is shell verification time, excluding browser interaction.

Recheck on an authorized standalone disposable VE using the attended harness below with observe-corpus@HOST and the empty-argument tool bigip_lab_observe_corpus. It requires this build with ASM and LTM nominal and the remaining levels none. It uses a private temporary file for each input, checks its digest, runs TMSH load sys config verify merge file, removes the file and checks snapshots. An OBSERVED result means capture completed. Inspect individual statuses. No reprovisioning or proposed configuration apply is performed by this tool.

The bundled WASM regression uses a synthetic minimal baseline. It checks for unsafe passes and selected observed diagnostic codes. This does not establish matched-baseline parity. Partial exports can omit real dependencies. Unsupported objects remain under review even when native verification accepted the sample. See [TMUI test sizing](TMUI-COVERAGE.md) for the separate static control inventory and assumptions.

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

All 13 additional modules returned to none. The standalone VE cannot demonstrate HA takeover or vCMP guest behavior. Reprovisioning has no independently qualified restore path in Studio. The remaining module workflows need scoped configuration adapters, baseline and inverse validation, and compatible provisioned appliances before they can receive native change verdicts.
