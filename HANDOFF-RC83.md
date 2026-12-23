# Insight BIG-IP Studio RC.83

Local branch `rc83-offline-recovery` starts at RC.82 `e9c612cb6b0e38834d3e2bce95718a77e3dfb795`. Read [the preceding handoff](HANDOFF-RC82.md) for controller history, supported wizard operations and the distinction between MCPD verify-merge and transaction validation.

## Evidence and scope

This build replays recorded TMOS 17.5.1.6 build 0.0.25 results through the shipped WASM worker. No new appliance requests or live rollback runs were made for this change. Each promoted case matches a recorded live recovery by configuration digest, version, build, provisioned modules and object count. Live recovery describes the historical lab exercise. The current generated script was checked offline against a synthetic baseline. The baseline uses nominal levels for recorded AFM, GTM and LC provisioning. Customer exports still need their own context.

Of 1,411 distinct cases, 1,067 were accepted including one hardware-only case. All 624 previous strict passes were retained. Another 325 now pass with a generated inverse and baseline match. Of the 118 remaining reviews, 117 are VE cases. No rejected, warning or inconclusive result passed. The suite retains 337 rejected cases with linked remedies, six warnings and one inconclusive case. Do not rerun the persistent iRules LX workspace case.

| First recorded workflow | Additional strict passes |
|---|---:|
| LTM | 34 |
| ASM + LTM | 77 |
| DNS | 53 |
| DNS + LTM | 53 |
| iRules | 2 |
| LC | 2 |
| ASM + DNS + LTM | 2 |
| AFM | 19 |
| ASM | 27 |
| AFM + LTM | 40 |
| AFM + ASM + DNS + LTM | 16 |

Workflow counts use one source per case. These are bounded declaration checks. They do not establish traffic behavior, Tcl execution, WAF policy content or enforcement, publication, logging or production compatibility. The separate 29 RC.82 wizard merge examples have seven strict passes on the default baseline. The historical corpus and wizard task counts have different denominators.

## Remaining reviews

* 67 cases start with an opaque object. Prioritize access policies and profiles, including APM with LTM. Require exact dependency and terminal-action semantics, a provisioned baseline, and recovery proof. Unreadable objects must remain blocked.
* 29 operational concerns cover monitor timing, pool capacity and rate masks. Preserve review of the original input and show the accepted alternative separately.
* 18 ASM cases involve inactive bindings or disabled protection. Treat enabling protection as a user-visible behavior change. Never silently enable a policy to clear review.
* Four DNS cases have insufficient provisioning context. Do not transfer results between deployments of the same input.
* Of the 117 VE reviews, 93 have prior live recovery, four transaction evidence, two unchanged state, one verify-only and 17 unreadable namespaces. These categories overlap the issue groups above.

## Reproduce

Use the offline Rust toolchain and Node 24. Baseline membership is pinned in `test/rc46-evidence.test.mjs`. The original ordered 442 VE fixtures and undo commands are pinned independently of current outcomes in `test/rc46-lab.mjs`.

```sh
cargo test --offline --locked --manifest-path offline/Cargo.toml
cargo test --offline --locked --manifest-path replay/Cargo.toml
cargo build --offline --locked --release --manifest-path offline/Cargo.toml --lib --target wasm32-unknown-unknown
python3 scripts/worker.py
node test/qualification.mjs
node --test test/*.test.mjs
node test/rc61-upgrade.mjs --rc82
node test/rc81-operations.mjs
node --test test/rc60-git.integration.mjs
node scripts/rc82-preflight.mjs
```

The controller preflight must run as its original WSL user. It returns a hold on the original journal. The two quarantines, missing trust policy, absent broker and zero signed dispositions remain unresolved. Production deployment is disabled. Do not change journal identity, clear holds, create replacement identities or alter either device to bypass recovery.

## Local validation and installation

448 Rust offline and 41 replay tests passed. Node reported 664 passes with six privilege-dependent skips. The privileged suite passed all 52 including those six. The omission tests exercised 69 empty inverses and 2,258 incomplete inverses. Chrome covered qualification filtering, wizard navigation, policy editing, merge review and offline rollback. The isolated container smoke, upgrade, recovery and loopback Git checks passed.

The WSL Docker image is `sha256:6f82463dcaefdc63bfca0fc852f66e3ebbb4192290407106fed2102f78069c5e`. Container `insight-studio-rc83` serves [Studio](http://localhost:8080/) from cloned data in `insight-studio-rc83-data`. RC.82 remains stopped with its original volume. The machine-local helper `/home/mike/insight-rc83-ui/update.sh rollback` restores the previous app and leaves any later RC.83 edits in its separate volume. The server injects the lab authentication and local summary attributes into the served HTML.
