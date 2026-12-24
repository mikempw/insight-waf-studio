# RC.91 paired transport validation

Studio compared offline predictions with two BIG-IP VEs running TMOS 17.5.1.6 build 0.0.25. On 24 December 2026 the [earlier 1,989 merges per VE](RC91-MCPD-MATRIX.md) were extended with 112 new merges per VE and a separate set of 24 TMSH batches per VE. The harness checked the original inventory and state on each side of validation. It discarded transactions. No device changes were committed.

## Results after fixes

| Merge result | ASM + LTM | APM + LTM | Both |
| --- | ---: | ---: | ---: |
| Accepted | 1,367 | 1,367 | 2,734 |
| MCPD rejection | 605 | 605 | 1,210 |
| Syntax rejection | 82 | 82 | 164 |
| Input rejection | 39 | 39 | 78 |
| Monitor or APM log warning | 8 | 8 | 16 |
| Total | 2,101 | 2,101 | 4,202 |

Rust and browser forecasts matched **4,202 of 4,202 merge outcome classes**. The three classes are possible acceptance, rejection risk and warning risk. Syntax and input failures can occur before MCPD. A class match does not predict a specific diagnostic. The [separate protocol trial](test/rc91-ve-protocol.json) matched **48 of 48** transactions, comprising 12 accepts and 12 MCPD rejections on each VE. The [earlier 40 transient transaction checks](RC91-MCPD-MATRIX.md#separate-tmsh-trial) remain separate.

These are post-fix results on known inputs. Compare the frozen [merge predictions](test/rc91-transport-plan.json) and [transaction predictions](test/rc91-protocol-plan.json) with the [paired merges](test/rc91-ve-matrix-transport.json) and paired transactions. Before correction, 12 merge forecasts were wrong and 10 were unknown. The earlier strict worker passed 48 rejected merges in this new set, including 36 already caught by the advisory check. Nine of the rejected transactions per VE initially passed strict validation. No frozen predictions or original VE outcomes were replaced.

## Reproduce an error and a correction

In Change verification, choose **Configuration merge** and **Build an HTTPS service with policies**. Select **Compare TCP and UDP** and choose UDP with a TCP profile. Generate and verify the draft. The strict validator blocks the incompatible profile. Choose **Use TCP and verify offline** to compare the TCP version. Cancelling preserves the UDP draft. Choose a UDP-compatible design if the application needs datagrams.

- Both VEs accepted all 32 tested linked TCP services and rejected their UDP counterparts with 01070734. Each pair differed only in the IP protocol. The service options include ASM, APM, AFM, DNS and network objects. A separate set of 24 profile lists was checked with both protocols.
- The strict validator checks effective transport after partial changes, flags web security without HTTP in the tested shape, and blocks the reserved VLAN name. One-sided TCP, client-only HTTP in the tested TCP batch, and reversed TLS contexts were rejected. Keep both sides or use the tested context. More complex attachments require separate evidence.
- A declared node and a member with a conflicting IP triggered 0107003b. A different member name reusing a declared address triggered 0107003a. Reuse the declared name and address, or allocate a distinct address. The model compares IP values within route domains.
- Both VEs accepted the tested UDP listeners with SSL profiles. The offline report keeps a review and requires an actual handshake test. DNS listeners also keep a review. Each exact rejected TMSH example offers an accepted alternative. Review scope and protocol changes before using it. Edits lose the recorded match.

## Coverage limits

The [reader](scripts/rc91-matrix-coverage.mjs) identifies 23 declaration families in 261 distinct sets. It covers all 153 authored pairs across 18 dimensions. Co-declarations alone do not exercise a traffic path. At least one tracked provisioning flag was absent in 739 declarations on the ASM inventory and 962 on the APM inventory. The previous limitations for iRules LX, SSLO, credential templates and licensing still apply. These results cannot establish every TMUI combination, customer baseline, version, TMM behavior or committed rollback. The [historical traffic inventory](scripts/rc91-traffic-coverage.mjs) finds no retained exact baseline and proposal binding for these new checks. The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) and live write holds remain separate. A positive forecast cannot unblock deployment.

## Recheck without a device

Use Node.js 24 on Linux x86-64 or WSL. Preserve the original RC.88 verifier under `offline/bin/rc88/`. Use the RC.91 transport strict binary as `offline/bin/linux-x86_64/bigip-offline` (SHA-256 `19a41157b1718c7146ea67955f64abe7ea0878fad983d9dd481774e40ca6ae5e`). The two browser workers are included in source. Build the forward CLI with the pinned toolchain or install the matching transport binary as `offline/validation/target/release/studio-validation`. The output of the test commands below is a local replay of recorded appliance evidence.

~~~sh
bash offline/validation/build.sh
node scripts/rc91-matrix.mjs --native
node scripts/rc91-matrix-index.mjs --native
node scripts/rc91-matrix-coverage.mjs --details
node scripts/rc91-protocol-replay.mjs
node scripts/rc91-protocol-index.mjs --check
node scripts/rc91-traffic-coverage.mjs
node --test test/rc91-matrix*.test.mjs test/rc91-protocol*.test.mjs test/rc91-traffic-coverage.test.mjs
python test/rc91-matrix-browser.py
~~~
