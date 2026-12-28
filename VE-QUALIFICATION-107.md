# Studio 1.07 VE qualification

This is a development record for the [41 remaining VE forms](VE-BACKLOG-106.md). The installed release and its published scope remain 1.06. Results here apply to the exact fixtures on standalone TMOS 17.5.1.6 build 0.0.25. A discarded validation covers the submitted commands only. No record on this page authorizes a production change.

## Read the evidence

| Run | What MCPD or the appliance reported | Consequence for Studio |
| --- | --- | --- |
| [Initial](evidence/capacity-107.json) and [smaller](evidence/reduced-107.json) module profiles | Of 17 proposals per VE, the ASM + LTM original accepted all 17. The APM + LTM original accepted 12. All five SWG proposals on the second VE failed with `01071008:3`. Each accepted proposal also passed the combined inverse check. | These are discarded provisioning transactions. Disk capacity, licensing and service health must be checked separately. |
| [Six-module copy](evidence/license-107.json) | The first VE's copy accepted the provisioning request for APM, ASM, CGNAT, FPS, LTM and PEM. All three readiness indicators said yes. The TMSH prompt reported `ModuleNotLicensed::Active`. The appliance log identified an unlicensed PEM feature. | Three attempts stopped before the first object verdict. The copy was removed. The original disk was unchanged, management was restored and only the boot identifier differed from the original baseline. The next copy trial excludes this profile. The observation does not establish the second VE's entitlements. |
| [DNS cache and resolver](evidence/dns-107.json) | Both VEs rejected absent deletes with `01020036:3` and duplicate creates with `01020066:3`. Both accepted creation and rejected all four combined inverse forms for each type with `01020036:3`. | The correct nested inventory syntax is `list recursive ltm dns cache transparent`, with the corresponding resolver kinds. Trailing `recursive` was interpreted as an object name on both appliances. Separate deletion from an existing fixture still needs testing. |
| [Original profiles](evidence/original-107.json) | The first VE accepted the detached bot-defense example and the second accepted the APM URL filter. Both passed combined inversion and rejected duplicate creation. | The URL filter uses APM. No SWG behavior or live traffic enforcement has been demonstrated. |
| [APM controls](evidence/original-107.json) | On the APM original, linking a policy to its consuming profile corrected standalone creation errors. Both linked forms failed combined inversion with `01070295:3`. Two LDAP examples returned `01071175:3`. Two proposed per-request spellings failed during staging. Linking the SWG profile changed the rejection to `01070734:3`. | No result from either per-request spelling is an MCPD verdict. Keep these forms outside deployment. |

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
node --test test/access-task-review.test.mjs test/cache107-lifecycle.test.mjs test/protection-qualification107.test.mjs test/module106-survey.test.mjs
cargo test --manifest-path offline/Cargo.toml --locked --offline --test ldap107
```
