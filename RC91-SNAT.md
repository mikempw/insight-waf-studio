# RC.91 source address translation

## Check a service

In **Configuration merge**, expand **Compare source address translation (SNAT)**. Choose **Missing translation pool** and **Verify SNAT offline**. The listener references an undeclared translation pool. The backend pool still exists. Choose **Check alternative offline** to use the declared translation pool. Studio checks the replacement independently. The example retains its nodes, service pool, persistence, transport, TLS, WAF and access profile attachments.

Use **Trace a request offline** to compare translation settings before the change, after it and after modeled rollback. The trace lists configured addresses when available. It cannot predict the translated address or port of a connection, ephemeral port capacity, the egress self IP, a firewall decision or return routing.

## Appliance observations

The controller performed validation-only merges on the two original VEs running TMOS 17.5.1.6 build 0.0.25. Both had LTM. One had ASM, the other APM. Neither had both security modules provisioned. The controller compared state before and after each merge. These observations cover declaration acceptance. They do not establish policy operation or packet delivery.

The [frozen forecast](test/rc91-snat-plan.json) covered 18 variants of six services. They included TCP, HTTP, HTTPS, WAF, access profiles and WAF with access profiles. Each VE [accepted 72 and rejected 36](test/rc91-ve-matrix-snat.json). Before correction, 68 observations across both VEs had no forecast and 36 had incorrect rejection predictions.

| Diagnostic | Trigger in the measured declarations | Correction to review |
| --- | --- | --- |
| 0107163f | Translation pool reference does not resolve | Check the partition and reference the declared translation pool. |
| 01071811 | SNAT selected without a pool | Supply a pool and reference it on the listener. |
| 01070147 | Referenced pool has no members | Use a verified address on the server network. |
| 01070710 | Address repeated with implicit and explicit route domain zero | Keep one unambiguous member. |
| 01070973 | Address in an unconfigured route domain | Check the intended routing domain before choosing an address. |
| 01020059 | Malformed IPv4 address | Use a valid address and verify ownership. |

Both VEs accepted the exact same IPv4 literal twice. They also accepted a pool specified without a type, with Automap or with type none. Studio keeps these combinations on review. Choose an explicit mode and remove redundant settings. The VEs accepted IPv6-only and mixed translation pools with IPv4 backends. An accepted declaration does not demonstrate a usable source for the server connection.

## Named translations and recovery

A second [frozen forecast](test/rc91-translations-plan.json) covered 40 named translation examples on HTTP and HTTPS. [Both VEs](test/rc91-ve-matrix-translations.json) accepted 28 each. Each rejected eight in MCPD, two as invalid inputs and two at syntax validation. The original verifier passed four rejected observations across the two profiles. A named member and its equivalent bare IP in the same pool produced 01070710. Two names declaring the same IP produced 0107176c. Keep a single unambiguous representation. A repeated identical member name was accepted for merge and remains on review.

For each of the 48 rejected declarations across both sets, Studio compares one replacement accepted on both VEs. The corrected forward advisory matches 296 of 296 observations on replay. It distinguishes possible acceptance and rejection risk. This is a post-correction comparison on known inputs. It does not guarantee the exact diagnostic or behavior of other proposals.

Of 200 accepted observations, 147 passed strict offline verification. The 47 newly reversible examples retain a traffic block. The other 53 restored only the modeled object list and remain under review. Negative controls blocked 1,216 incomplete inverses, 164 premature pool deletions and 60 premature translation deletions. A listener must release the translation pool before its removal. A pool must release the member before deletion of its translation, including references by address. The [original 73 recovery reviews](RC91-RECOVERY-REVIEWS.md) require separate evidence.

## Reproduce offline

Use Node 24, matching Linux binaries and the pinned observation files. The Chrome test uses local examples. No appliance credentials are required for replay.

```sh
node --test test/rc91-snat*.test.mjs test/rc91-tmm-parity.test.mjs
node scripts/rc91-matrix.mjs --native snat translations
node scripts/rc91-service-audit.mjs --snat --native
python test/rc91-snat-browser.py
```

The [historical traffic check](test/rc91-tmm-parity.test.mjs) changes only the Automap setting on an earlier HTTP fixture. Eligible backends stay the same but the altered commands no longer match the original receipt. Neither this comparison nor the offline undo tests verify live traffic or committed recovery. Both incident holds and the production restriction remain active.
