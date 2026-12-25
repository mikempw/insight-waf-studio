# RC.91 three-family validation

On 24 December 2026 Studio checked every unordered selection of three of its 18 example families on both original VEs running TMOS 17.5.1.6 build 0.0.25. Each of the 816 selections has one standard file and one negative control. The current offline predictions match all 3,264 recorded accept or reject outcomes. The paired guard reported unchanged device state at every check. Studio did not commit a configuration.

| Result for the three-family suite | ASM + LTM | APM + LTM |
| --- | ---: | ---: |
| Reference accepted | 816 | 816 |
| Control rejected by MCPD | 739 | 739 |
| Control rejected by syntax validation | 77 | 77 |
| Missing or mismatched decisions | 0 | 0 |
| Accepted with strict model pass | 120 | 56 |
| Strict passes still blocked by risk checks | 36 | 21 |
| Accepted with strict model review | 696 | 760 |

## What the results establish

A match predicts the forward outcome for these files. In 70 missing-pool controls MCPD returned 01020036 on one VE and 01020056 on the other. The same choice of error code was not required. The UI retains both codes. Both VEs accepted the reference including a pool and its listener. The test does not establish that the backend is healthy.

Each profile originally had 10 strict passes and 806 accepted reviews. The revised model verifies 110 additional inverses on ASM + LTM and 46 on APM + LTM. For each new pass the test checks the exact proposal and inverse hashes, modeled profile and both original VE acceptance records. The receipts cover forward validation only. The rollback runs inside Studio. Of the 176 strict passes, risk checks still block 57.

The current rollback audit compared 5,051 native Rust and WebAssembly reports for all 1,456 remaining accepted reviews. In 1,184 cases deletion restored the modeled object list and an incomplete inverse failed. These cases remain under strict review. Of those, 32 had a separate passing example with different modeled provisioning. The other 272 accepted reviews involve SSLO provisioning. Deleting other objects would leave that change in place. The VEs were never reprovisioned. No test supplied committed appliance rollback or deployment approval.

## Scope of a family

| Studio example | Reference objects |
| --- | --- |
| LTM | Pool and virtual server |
| ASM | WAF policy |
| APM | URL filter |
| AFM | Firewall rule list |
| DNS / GTM | Datacenter |
| SSLO | Provisioning level declaration |
| CGNAT | Translation pool |
| PEM | Policy |
| AVR | Analytics profile |
| iRules | Rule |
| Client TLS | Client SSL profile |
| Network | VLAN |
| System | Application service |
| Device groups | Device group |
| Partitions | Administrative partition |
| DoS | DoS profile |
| Fraud Protection | Anti-fraud profile |
| URL database | URL category |

These are independent co-declarations with the specific references in the generated files. This experiment does not test every field permutation, module, provisioning arrangement, application policy, TLS handshake, request path or TMM response. The controls change one family in 781 groups. In 35 groups lacking an intrinsic fault they append a client SSL profile with a missing parent. Removing that extra object demonstrates the effect of the fault. For some other failures the reference changes the design, such as replacing an LDAP declaration with a URL filter. The editor identifies those alternatives explicitly.

## Traceability

The [first 54 groups](RC91-STATE.md) retain their original order and receipts. The [initial triple forecast](test/rc91-triples-plan.json) left 106 forward observations unclassified. The [revised rules](test/rc91-triples-candidate.json) were scored separately. The [remaining 762 groups](test/rc91-triple-coverage-plan.json) had fixed predictions in `7cc702b` before the corresponding six batches ran. None of those 3,048 observations required a forecast change.

The original [paired observations](test/rc91-ve-matrix-triples.json) and six follow-on batches are stored separately. Each new batch has 127 reference files and their controls per VE.

| Batch | Accepted on both VEs combined | MCPD rejections | Syntax rejections |
| --- | ---: | ---: | ---: |
| [1](test/rc91-ve-matrix-cover1.json) | 254 | 254 | 0 |
| [2](test/rc91-ve-matrix-cover2.json) | 254 | 232 | 22 |
| [3](test/rc91-ve-matrix-cover3.json) | 254 | 254 | 0 |
| [4](test/rc91-ve-matrix-cover4.json) | 254 | 234 | 20 |
| [5](test/rc91-ve-matrix-cover5.json) | 254 | 150 | 104 |
| [6](test/rc91-ve-matrix-cover6.json) | 254 | 254 | 0 |

Across the expanded RC.91 matrix, correction, setting and three-family suites there are 7,756 paired-profile observations including repeats. The lookup has 3,859 distinct declaration or template keys per profile. Three of the new negative files already existed as pair controls. The earlier credential templates remain ineligible for exact verification. The synthetic all-fault sweep has separate scope and no independent appliance credit.

The synthetic sweep compared 4,694 native Rust and WebAssembly predictions. Each profile included 816 references and 1,531 fault variants. Strict validation failed 1,515 fault variants and the parser blocked the remaining 16 for duplicate virtual server declarations. The sweep checks the historical digest separately by projecting newly modeled passes back to the earlier advisory. The current digest uses the actual worker output.

## Reproduce offline

Use the repository Node.js 24 and Rust toolchains with the Linux binaries described in [Studio Offline](STUDIO-OFFLINE.md). These commands use recorded results only.

~~~sh
bash offline/validation/build.sh
node scripts/rc91-triple-audit.mjs --native
node scripts/rc91-triple-sweep.mjs --native
node scripts/rc91-extended-index.mjs --native
node --test test/rc91-triple*.test.mjs
node --input-type=module -e "import {coverageParts} from './test/rc91-triple-coverage.mjs'; import {rehearsalAudit} from './scripts/rc91-rehearsal-audit.mjs'; console.log(await rehearsalAudit(true,['triples',...coverageParts]))"
~~~

The [RC.91 prerelease](https://github.com/mikempw/insight-waf-studio/releases/tag/v1.0.0-rc.91) includes a matched set of six `-triples` files. In **Configuration merge**, open **Check a three-module example**. Select up to three filters, a profile and a standard or negative example. Changing the proposal or baseline invalidates its exact match.
