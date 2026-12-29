# Studio 1.07 VE qualification

This is a development record for the [41 remaining VE forms](VE-BACKLOG-106.md). The installed release and its published scope remain 1.06. Results here apply to the exact fixtures on standalone TMOS 17.5.1.6 build 0.0.25. A discarded validation covers the submitted commands only. No record on this page authorizes a production change.

## Read the evidence

| Run | What MCPD or the appliance reported | Consequence for Studio |
| --- | --- | --- |
| [Initial](evidence/capacity-107.json) and [smaller](evidence/reduced-107.json) module profiles | Of 17 proposals per VE, the ASM + LTM original accepted all 17. The APM + LTM original accepted 12. All five SWG proposals on the second VE failed with `01071008:3`. Each accepted proposal also passed the combined inverse check. | These are discarded provisioning transactions. Disk capacity, licensing and service health must be checked separately. |
| [Six-module copy](evidence/license-107.json) | The first VE's copy accepted the provisioning request for APM, ASM, CGNAT, FPS, LTM and PEM. All three readiness indicators said yes. The TMSH prompt reported `ModuleNotLicensed::Active`. The appliance log identified an unlicensed PEM feature. | Three attempts stopped before the first object verdict. The copy was removed. The original disk was unchanged, management was restored and only the boot identifier differed from the original baseline. The next copy trial excludes this profile. The observation does not establish the second VE's entitlements. |
| [DNS cache and resolver](evidence/dns-107.json) | Both VEs rejected absent deletes with `01020036:3` and duplicate creates with `01020066:3`. Both accepted creation and rejected all four combined inverse forms for each type with `01020036:3`. | Trailing `recursive` was interpreted as an object name on both appliances. The later populated trial below disqualifies the leading `recursive` nested lookup as an absence check. The 24 discarded controls retain their original scope. |
| [Original profiles](evidence/original-107.json) | The first VE accepted the detached bot-defense example and the second accepted the APM URL filter. Both passed combined inversion and rejected duplicate creation. | The URL filter uses APM. No SWG behavior or live traffic enforcement has been demonstrated. |
| [APM controls](evidence/original-107.json) | On the APM original, linking a policy to its consuming profile corrected standalone creation errors. Both linked forms failed combined inversion with `01070295:3`. Two LDAP examples returned `01071175:3`. Two proposed per-request spellings failed during staging. Linking the SWG profile changed the rejection to `01070734:3`. | No result from either per-request spelling is an MCPD verdict. Keep these forms outside deployment. |

## Rechecking the second VE

The [first populated cache trial](evidence/cache-107-interrupted.json) used a disposable copy of the second VE. After the create, the root query `list recursive ltm dns cache transparent` returned zero rows with exit status zero. Its postcondition failed at exit 87. The supervisor withheld the inverse. The local `/Common` listing, the absolute object lookup and the full root listing each showed one matching three-line object. Removing just that stanza from the observed bytes reproduced the complete pre-create fingerprint. The trial ended by returning to the detached original disk. It earned no rollback receipt.

The revised check requires the exact bare-name object in `/Common` and the partition-qualified object in the full recursive root view. It rejects an unexpected cache in any partition, a partial view, additional properties and unreadable inventory. Deletion still requires a fresh validated inverse, a matching complete post-image and the reserved management channel.

The [first complete transparent cache receipt](evidence/transparent-107-first.json) on the second copy records separate create, post-state inverse validation and deletion. MCPD still rejected the combined proposal. This trial identified an empty `ltm dns cache global-settings { }` singleton in the global view. Its complete bytes remain in the rollback digest.

The resolver trial stopped after creation at exit 87. Local inventory contained `route-domain 0` and the full listing contained `route-domain Common/0`. Excluding the observed resolver alone reproduced the pre-create digest. A fresh trial must require both forms of that specific default. Missing, additional, incorrectly scoped or nonzero domains cannot confirm restoration. The first resolver copy was retired without issuing a blind delete.

The [boot comparison](test/original107-comparison.mjs) checks two stable readings on each side of a reboot. An early sample on the copy differed outside the SSL keys as services started. Once active, both the copy before provisioning and the restored original differed from the pre-test original only in protected passphrase representations on SSL key records. The saved files and SSL metadata matched. This locates the byte difference observed in these boots. It cannot establish equality of the protected values, reconstruct a historical digest, or exempt these fields from the transaction checks.

## Paired DNS restoration

The [four live controller receipts](evidence/cache-107-live.json) bind source `9822dc0` to two standalone copies with APM, ASM and LTM nominal. Each row below represents one independent reservation. The controller confirmed the complete configuration twice after removal and confirmed it again after management isolation ended.

| VE | Object | Create and delete in one discarded transaction | Delete from the observed post-create state | Committed result |
| --- | --- | --- | --- | --- |
| F5BIGIP1 | Transparent cache | Rejected `01020036:3` | Clean | Restored |
| F5BIGIP1 | Resolver | Rejected `01020036:3` | Clean | Restored |
| F5BIGIP2 | Transparent cache | Rejected `01020036:3` | Clean | Restored |
| F5BIGIP2 | Resolver | Rejected `01020036:3` | Clean | Restored |

A combined rejection does not establish that the inverse will fail against an existing object. These tests deliberately use disposable disks because no separate delete can be validated on the empty preimage. No production fallback retries a rejected combined transaction. The result applies only to the two named detached caches, including the measured default route domain. Packaged DNS workflows, profile references and answers to DNS queries remain unverified.

## Recheck locally

Use Node 24.18.0 from the repository root. These tests replay the committed evidence and use synthetic inventories and transports. They do not contact a BIG-IP.

```sh
node --test test/profile107.test.mjs test/access107.test.mjs test/cache107.test.mjs test/carrier107.test.mjs test/protection107.test.mjs test/combined107-exercise.test.mjs test/waf107.test.mjs
```

The [original qualification guide](MCP-QUALIFICATION.md) describes the historical scope. For new live evidence keep the two enrolled targets, command bytes, original state, separate operating environments and isolated worker receipts distinct. Verify the inverse against the actual post-change state, service continuity, original configuration and cleanup. A failed precondition or a missing acknowledgement remains unresolved until the state has been inspected.

## Interrupted protection exercise on the second VE

The [Linux lab record](evidence/protection-107-interrupted.json) captures a disposable copy with APM, ASM and LTM nominal. MCPD accepted the detached URL filter and bot profile, accepted each combined inverse and rejected both duplicates with `01020066:3`. The HTTP controls completed 32 requests and the TMM counter advanced by 32.

- The URL filter history reached `RESTORED`.
- The bot-defense profile reached `DISPATCHING`. The appliance showed the new object, but the guest stopped at exit 89 before confirming the rest of the configuration. The generated 83-line stanza contained 24 unindented lines. The original parser treated these as separate objects. Excluding that exact stanza in a read-only comparison still left a difference. Do not attribute the entire failure to formatting.
- The updated parser requires the exact measured profile digest before excluding the stanza. The separate sibling check remains mandatory. The lab dispatcher blocks further bot writes. Neither the incomplete Linux run nor either synthetic sample qualifies a change.
- The supervisor restored the original 114 GiB disk, checked its identity and saved configuration, and removed the temporary disk and snapshot. Both VEs were active with their original module allocations. No QA objects or data-plane fixtures were found on the second original. Its running digest changed across the reboot. The pre-test digest alone cannot identify the changed fields. Keep this separate from the failed check on the disposable copy.
- Windows and Docker completed local controller lease tests. Neither ran these live changes. The isolated DNS lifecycle fixtures have synthetic tests only. They require a disposable copy, the original inventory, a reserved management path and a fresh scoped grant. The device must accept deletion from the exact post-create state before the runner can dispatch the inverse.

The Rust regression checks that the pinned offline engine fails the direct LDAP transaction before staging. It reports a generic transaction failure. The wizard supplies the recorded missing-DN explanation using the real TMSH evidence. The corresponding two-field declaration remains under review.

Recheck the remaining focused cases with Node and Rust from the repository root.

```sh
node --test test/access-task-review.test.mjs test/cache107-lifecycle.test.mjs test/cache107-live.test.mjs test/original107-comparison.test.mjs test/protection-qualification107.test.mjs test/module106-survey.test.mjs
cargo test --manifest-path offline/Cargo.toml --locked --offline --test ldap107
```
