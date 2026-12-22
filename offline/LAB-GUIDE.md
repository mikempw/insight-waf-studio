# RC.26 lab readiness

**[RC.45 safety restrictions](../RC45.md)** supersede earlier write instructions. Production deployment, real fleet staging, direct inactive policy writes and new live source capture are disabled. Preview, simulation, inspection and emergency cleanup remain available.

## Start offline

All examples in this section work without SSH or a BIG-IP. Start in the extracted folder on x86-64 Linux or WSL. Use a new private workspace for real data.

~~~sh
umask 077
tool=./bin/linux-x86_64/bigip-offline
"$tool" synthetic 10000
"$tool" synthetic 10000 --case 27 > example-job.json
"$tool" review example-job.json
"$tool" benchmark examples/benchmark.json --dry-run
"$tool" benchmark examples/benchmark.json --replay examples/fixture-recording.json
~~~

The last two commands intentionally return REVIEW (exit 2). The synthetic generator uses 10 parameterized families on four release targets. It checks modeled decisions, generated inverses and injected interruptions. The replay example contains only fixtures. In the standalone app choose **Change lifecycle → Replay recording → Try example**. Agreement from synthetic examples is kept separate from device measurements.

## Scope of the first device trial

Use a disposable, isolated, standalone LTM VE with synthetic configuration and a restorable snapshot. Start on one known build. Confirm independently that the account, device, build, licensing and provisioned modules are appropriate. Keep production, traffic-serving, HA, synchronized or shared devices out of the test. The software cannot prove the device is an isolated VE.

The live CLI is experimental. The preflight checks a standalone status, an LTM level of nominal, minimum or dedicated, exact version and build, the SSH user and literal IP bound to the known_hosts file, Bash and command availability, configuration read access, temporary directory access and the ability to open and discard an empty transaction. The probe changes no running objects. It cannot prove authorization for every later operation. Host key verification is mandatory. No passwords, SSH agent, auto-enrollment, forwarding or automatic retries are used.

The remote account needs an approved shell that can invoke /bin/bash, tmsh, sha256sum and standard text utilities. Use a dedicated known_hosts file with a verified exact pin and a dedicated noninteractive SSH identity with restricted file permissions. The probe uses C-locale command outputs. Permission failures, unavailable commands, banners on standard output, unexpected layouts, moving state or incompatible builds can prevent the check. Stop and inspect the lab before proceeding. Never weaken the checks to collect a score.

## 1. Inspect the sandbox

Only run the following sections when authorized for the specific lab. Replace documentation values with independently verified lab details. The probe opens SSH but sends no candidate. Redirect only to a new file.

~~~sh
umask 077
set -C
tool=./bin/linux-x86_64/bigip-offline
lab=labuser@192.0.2.10
pins=/path/to/known_hosts
identity=/path/to/key
"$tool" lab-probe "$lab" "$pins" "$identity" --inspect-standalone > profile.json
~~~

A successful probe returns REVIEW (exit 2) with a profile. Verify the version, build, role and sandbox identity against your change record. Protect this profile separately. Two probe snapshots must agree. The profile contains digests and appliance metadata. Treat it as confidential. A local profile is an operator-controlled trust input.

## 2. Match the baseline

Use exact unedited command output, including trailing newlines. Capture the first command's standard output into a private local file named running.conf through an approved lab console or export channel. The second command produces the optional network companion. Run each on the VE with the same account. Never combine the two outputs in one file.

~~~sh
tmsh -q -c 'cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive'
tmsh -q -c 'cd /; list net vlan recursive; list net route-domain recursive; list net self recursive'
~~~

The saved bigip.conf used for routine offline analysis can differ from these running exports. The live gate requires a byte match of the scoped LTM export and any supplied network companion. The full visible running listing from **cd /; list recursive** is hashed on the lab to detect other changes. The full listing is never copied back by the adapter. These comparisons are limited to what the selected account and commands expose. An optional companion adds visibility into the selected network objects. The approach does not establish full MCPD state equality or detect changes that appear and disappear between samples.

## 3. Prepare a single proposal

Run the offline verifier first and inspect generated rollback, dependencies, risk and target. For live trials choose the native subset below. Use strict fully qualified paths and one simple setting per stanza or command. Keep individual inputs within 32 KiB and 50 statements. The browser and offline CLI continue to support their broader syntax.

| Object | Allowed settings for a merge or modify |
|---|---|
| ltm pool | monitor with one full path, min-active-members with an unsigned integer, load-balancing-mode using round-robin, ratio-member or least-connections-member |
| ltm virtual | pool with a full path or destination with a partition-qualified literal IPv4 address and numeric port |
| ltm node | connection-limit with an unsigned integer |

For a merge, use whitespace-delimited stanzas such as **ltm pool /Common/orders { monitor /Common/tcp }**. For a transaction, use one modify statement per line. A pool creation with one monitor or deletion of a single pool is also permitted. Keep generated controls out of the input. The adapter constructs exactly one transaction with a validate-only submission. The supported subset excludes arbitrary Tcl, shell syntax, embedded transaction controls, free-text fields and credential-bearing settings. Sensitive keyword checks are conservative and incomplete. Review all names and values before sending. Never use production secrets or a real UCS in the lab.

~~~sh
"$tool" merge running.conf candidate.conf --target 17.5.1.6
"$tool" transaction running.conf candidate.tmsh --target 17.5.1.6
~~~

Replace the sample version with the pinned version. If the proposal depends on missing objects, stop. The single-case adapter requires a passing check, a verified rollback and no blocking risk. A technical REVIEW or missing rollback cannot be overridden. A separate risk review can remain pending after successful local verification.

## 4. First native comparison

Choose one command at a time and check results before proceeding. Start with a known-good merge. Continue with a known-good short batch only after independently confirming no running change, no residual temporary file and no open transaction from the first trial.

~~~sh
"$tool" compare-on-trusted-device running.conf candidate.conf "$lab" "$pins" "$identity" --send-candidate --profile profile.json
"$tool" compare-on-trusted-device running.conf candidate.tmsh "$lab" "$pins" "$identity" --send-candidate --profile profile.json --transaction
~~~

Optional **--network network.conf** and **--target VERSION** must match the profile. The legacy verify-on-trusted-device command now requires **--profile PROFILE --base RUNNING_EXPORT** after the send flag and uses the same single-merge checks.

The CLI probes before sending, verifies the local baseline against the profile and checks the received payload length and SHA-256 digest. Immediately before validation it checks the snapshot again. The two native paths use **load sys config verify merge file** and **submit cli transaction validate-only**. The payload travels via SSH stdin and a private temporary file. The transaction text also appears in tmsh process arguments and can enter system logs. The adapter removes the temporary file on normal completion and compares the running snapshot afterward, including on native rejection. There is no apply, save, sync or automated rollback on the VE.

**Stop immediately** after a timeout, interrupted SSH session, cleanup error, unexpected response or changed snapshot. The result is unknown. Inspect the lab configuration and temporary files using the lab recovery procedure. Restore from the lab snapshot if necessary. Do not treat missing evidence as success.

## 5. Benchmark and replay

Build a local manifest from files using the helper below or the example schema. The helper invokes only a local dry run. An input marked FAIL must independently fail the offline forward checks. Only use FAIL for intentionally invalid synthetic validation tests on the isolated sandbox. No failed case can become an approved deployment. All positive cases need verified rollback. The dry run validates the entire batch before any live call.

~~~sh
python3 scripts/make-benchmark.py running.conf 17.5.1.6 lab-cases.json --case merge PASS candidate.conf --case transaction PASS candidate.tmsh
"$tool" benchmark lab-cases.json --dry-run --profile profile.json
~~~

The dry run returns REVIEW. Check the case order, intended rejection labels, proposal digests, local decisions and rollback results against your private test manifest. Confirm the exact build, lab isolation and approved test set again. There are at most 50 cases and the sum of baseline and network sizes multiplied by case count is limited to 32 MiB.

~~~sh
"$tool" benchmark lab-cases.json "$lab" "$pins" "$identity" --profile profile.json --send-candidates --confirm-alignment > benchmark-report.json
"$tool" benchmark lab-cases.json --replay benchmark-report.json
~~~

Only the first command in this pair contacts the lab. A transport or state mismatch stops the batch without a score. A completed benchmark includes the **recording** object. Its ordered observations contain timestamps, mode, build, status, selected diagnostic ID, hashes and snapshot-match evidence. Reports use numbered cases and omit raw commands, configuration, original IDs, host, key and device output. Retain the separate manifest privately. Record digests detect accidental corruption. They do not authenticate who captured the result. Only accept reports from a trusted source.

For offline playback choose **Change lifecycle → Replay recording** and load the original manifest and completed report. Generic JSON, REST and MCP interfaces can perform the offline **playback** operation with these two JSON objects. They cannot run a live probe or benchmark. Replaying a file repeats the offline prediction against the recorded outcome. It does not rerun the device test.

## 6. Interpret results

A false pass means the simulator accepted a case the device rejected. Review every such case before expanding testing. A false rejection means the simulator declined a case the device accepted. Agreement uses decisive pairs only. Review and excluded counts, both kinds of error, sample size, release and mode must accompany any percentage. An unknown or ambiguous result stays inconclusive. Only one recognized rejection ID on a nonzero command can contribute a native rejection. A matching rejection is a useful benchmark result and remains a blocked change.

Targets for later qualification are at least 99.9% agreement and zero false passes on representative aligned device cases. Neither is established by the synthetic generator. Never use the benchmark exit code as a change approval. Live rollback execution, general-purpose TMSH, non-LTM provisioning coverage, HA tests, performance on hardware and appliance conformance remain outside this trial.

## References

- [F5 sys config and verify](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/sys/sys_config.html)
- [F5 cli transaction and validate-only](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/cli/cli_transaction.html)
- [F5 list and recursive display](https://clouddocs.f5.com/cli/tmsh-reference/latest/commands/list.html)
- [F5 BIG-IP log messages](https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/log-messages.html)
