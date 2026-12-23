# Insight BIG-IP Studio RC.86

Local branch `rc86-appliance-qualification` starts at RC.85 `7ec83ab8da6726bb8e703ca5726325cfe58140ca`. See [RC.85](HANDOFF-RC85.md) for the historical strict offline corpus. RC.86 adds fresh validation on the two original sandbox VEs, diagnostics and an explanation in Release readiness. **Production and device writes remain blocked.**

## What ran on 23 December 2026

The attended WSL controller used the original pinned pair, journal, archive, SSH host identities and MCP tools. Both VEs ran TMOS 17.5.1.6 build 0.0.25. The controller checked the pair before and after each suite. All sessions were closed. No configuration was committed, no module provisioning changed and no live rollback, HA fault, traffic exercise, snapshot or restart occurred.

| Fixed live check | F5BIGIP1 ASM + LTM | F5BIGIP2 APM + LTM |
|---|---:|---:|
| Declaration verify-merge | 27 accepted | 2 accepted |
| Network transaction dry runs | 4 accepted | 4 accepted |
| Additional transaction dry runs | 6 accepted | 6 accepted |
| Invalid VLAN controls | 2 expected rejections | 2 expected rejections |
| Warning and correction verify-merge | 69 accepted | Outside this profile |

All 122 checks produced the expected result. This is the outcome of this selected suite. It does not measure total TMUI coverage, production qualification, or equivalence to MCPD. The 69-case run includes 47 flagged originals and 22 distinct alternatives. Of these 69, 37 matched the earlier ASM/LTM provisioning and 32 were newly observed without the GTM module from their original capture. The 47 originals still require review for operational or WAF behavior. All 22 alternatives passed offline recovery. MCPD accepting a declaration does not prove its service behavior.

[Sanitized results](test/rc86-live.json) contain the ordered check digests and validation-only flags. The operator projection is pinned in [release readiness](scripts/release-readiness.mjs). It has no independent observer signature. The strict historical result is unchanged at 993 of 1,067 accepted inputs with modeled rollback. The 74 held originals comprise 47 with separate alternatives, 17 unreadable namespaces, seven platform cases, two ephemeral credential templates and one hardware-only vCMP case.

## Why the holds remain

* [F5BIGIP1, RC.52](RC52.md) lost the controller after commit. A supervisor observed 16 changed and 16 restored responses. The journal lacked a pinned recovery authority and challenge. Retrospective authentication of those observations is unavailable.
* [F5BIGIP2, RC.56](RC56.md) stopped when the replacement worker counted both pending incidents instead of the intended scope. Teardown restored the running digest before service proof. The temporary signing identities were lost. The target-specific worker correction protects subsequent rehearsals.
* [RC.57](RC57.md) describes the cross-device write lock. HA operations can affect the peer. The original archive matches all 16 journal records. Two are pending and quarantined, with no disposition and no active reservation. The physical VEs are reachable. The fresh pair comparison reproduces the software-update-status difference on F5BIGIP1. F5BIGIP2 matches the original running digest. No change was made to DNS or update settings.
* The preflight found no installed trust policy, broker endpoint, default relay executable, service unit or relay script. The controller has Node 24 in a custom location. Default path checks are advisory. The [lost-key review](RC65.md) requires independent custody, an exclusive management lock, fresh observation and separate signed decisions. A valid retirement preserves the unverified incidents and does not authorize re-entry. A separate prospective admission procedure and fresh restoration and continuity proof are required. Recreating keys, resetting the journal or changing target identity would invalidate the history.
* The [retirement handoff](RC76.md#receiving-a-fresh-retirement-request-in-rc86) now publishes a fresh request before collecting signatures. The isolated Docker exercise waited for the request, checked its entire contents, then generated fixture signatures. It preserved both quarantines and denied further checks on lock loss. Live independent custody and timing remain unproven. The [prospective review](RC75-APPROVALS.md#prospective-review-handoff-in-rc86) also passed the isolated handoff under a new writer lock. Its result permits independent review only. No live recovery action was attempted.
* The evidence checker now rejects substituted or reordered cases. The recorded appliance outcomes above have not changed.

## Reproduction and status

From the original WSL user, use Node 24 and the environment in [RC.83](HANDOFF-RC83.md). Both diagnostics below should report HOLD. Use the actual journal rather than a copy for diagnostics. Keep raw device output, addresses, credentials, and private authority material outside the repository.

```sh
node scripts/rc82-preflight.mjs
node scripts/disposition-check.mjs
node --test test/rc86-*.test.mjs test/rc82-preflight.test.mjs test/rc57-release.test.mjs
node test/rc61-upgrade.mjs --rc85
```

Use the original [attended transport](RC58.md#reproduction) and [RC.82 sequence](HANDOFF-RC82.md) only with authorized operator access. The fourth suite uses scope `merge-rc86-asm` and tool `bigip_lab_merge_rc86_asm` with an empty arguments object. The paired `drift-rc73` checks must match before and after. The fourth private directory holds compact JSON named `results.json` with before, report and after. The [collector](scripts/rc86-evidence.mjs) accepts the four ordered private directories within an hour and refuses to overwrite the committed result. Use a new evidence path for a new run. Never rewrite a historical observation to clear a hold.

After the handoff changes, 728 standard Node tests passed. Six ownership tests required root and were covered in the 66 passing privileged tests. Both isolated Docker service tests, disaster recovery, upgrade, synthetic controller loss and loopback Git integration passed. To reproduce both service paths run the following from WSL with Docker access.

```sh
bash test/rc75-installed.sh insight-waf-studio:1.0.0-rc.86
RC76_PROVIDER=1 bash test/rc75-installed.sh insight-waf-studio:1.0.0-rc.86
```

The shell test copies current source into a disposable, network-isolated container. The local Studio image below predates the handoff changes. These changes run on the attended controller and independent approval host. No approval service has been installed on the Studio web server.

Earlier RC.86 checks passed 466 Rust offline tests, 41 replay tests, 685 standard Node tests plus a privileged suite of 52 that covered all six standard skips. The Docker smoke, upgrade, recovery, simulated controller failure and loopback Git drills passed. Chrome covered desktop and mobile readiness, keyboard navigation, qualification filters, APM, verification and wizard workflows.

[Local Studio](http://localhost:8080/) runs as `insight-studio-rc86` on image `sha256:012f29e5c99e139fbc055aedebaf0796abe059caef85dfdd8e36e68e9052ffbb`. The new data volume is `insight-studio-rc86-data`. The previous RC.85 container is stopped and its data remains intact. The local WSL helper `/home/mike/insight-rc86-ui/update.sh rollback` resumes that previous app, leaving later edits on the RC.86 volume.
