# Studio 1.0 qualification record

Studio registers 40 controller tools and one standalone offline tool. A tool can operate on local data, a VE, or a separate Replay controller. The table describes the required environment. The paired observations record only measured cases.

| Operations | Count | What a pass requires |
| --- | ---: | --- |
| Setup status, device inventory, disconnect and forget | 4 | Session isolation, correct inventory, durable storage and no credential leakage |
| Probe, connect, list and compatibility | 4 | Pinned TLS identity, authenticated VE response and distinction between empty and unavailable ASM |
| Policy export, coverage, history, checkpoint, create and update previews | 6 | A populated ASM device, matching export, revisions and findings. Preview gives no authority to import. |
| Saved and workspace policy plan and stage | 4 | Correct plan and single-use confirmation. Staging is simulation only. |
| Sandbox status, review and test | 3 | Replay capture and complete cleanup evidence |
| Guided status, review, start, stop, run, purge, cancel, emergency and recover | 9 | Dedicated Replay controller, owned session and a matching source |
| VE status, preview and apply | 3 | Replay setup controller. Live apply is limited to recovery. |
| Trusted VE inspect and compare | 2 | Same target, current export, real validate-only forward and inverse, unchanged snapshot |
| Enrollment, status, review, deploy and rollback | 5 | Controller enrollment, authorized receipt, post-image and verified restoration on standalone VE |

Run the populated tests on a built checkout with Node 24.

```sh
node --test --test-concurrency=1 test/mcp-*.test.mjs test/studio-mcp.test.mjs test/device-flow.test.mjs test/rc45-server.test.mjs
```

The fixtures use controlled iControl responses, a loopback HTTPS Replay service and synthetic SSH and service responses. They can reproduce failure paths without modifying a device. The tests include stale snapshots, replayed receipts, missing backend evidence, invalid approvals, missing policy ownership and post-change recovery. They cannot prove live compatibility.

## Paired lab procedure

The lab controller runs in an isolated Linux checkout. Use `bash test/build-attended-lab.sh /absolute/new/qa-directory` with the locked dependencies available. This builds a separate Rust test executable that requires private, preauthenticated OpenSSH master sockets. The enrolled controller verifies the host pins before opening them. The exercise verifies the selected target, login, guest MAC and baseline. Its transport cannot open a replacement network connection. Never distribute this checkout as the operator package. Ordinary packages use the unchanged key-based verifier.

The authenticated lab runner passes the existing enrolled inventory binding, session sockets and known hosts file to `checkPair` in `test/attended-lab.mjs`. The comparison uses the same MCP lab child, native rules, TMSH validation and rollback checks as Studio. Temporary live deployments use the attended, isolated controller and its fixed proposals, one target at a time. A completed exercise must return to its starting configuration and restore host connectivity. No configuration export, credential or appliance identity belongs in this record.

## Stacked service receipts on the 1.0 controller

[Recorded service trials](evidence/wizard-trials.json) cover seven wizard tasks in three consecutive changes on each standalone VE. The first adds a node, a pool with a reachable lab backend, and a TCP virtual server. The second edits the pool monitor, the node connection limit and the virtual server's pool. The third attaches the client TLS profile. Each receipt must be current, single use and visible through status. Studio undoes the changes in reverse order and checks that status returns to AVAILABLE.

Each successful run included twelve groups of sixteen HTTP requests against the independent lab service. Both runs returned the expected backend for every request. These requests check service continuity. They do not establish a TLS handshake, WAF enforcement or health for arbitrary customer applications.

An earlier trial used a new member without a responding backend. The monitor went from checking to down after the operator retained the receipt. The controller refused a mismatched rollback. The attended cleanup compared the entire recorded post-image, allowing exactly that one observed monitor transition, confirmed both original HTTP backends and validated the fixed inverse batch. The original running and saved configurations matched after cleanup. That recovery counts only as incident cleanup. The replacement trial uses a reachable backend and waits for two matching healthy readings before retention. The ordinary operator still refuses unexplained drift.

## Paired wizard coverage

The qualification checkout at `72ebc8e` exercised each of the 17 typed wizard tasks on standalone TMOS 17.5.1.6 build 0.0.25. F5BIGIP1 had ASM and LTM provisioned. F5BIGIP2 had APM and LTM. These are fixed examples on two lab configurations. Module provisioning alone does not qualify a policy or guarantee compatibility on another device.

| Workflow | Tasks | Receipts per VE | Acceptance checks |
|---|---:|---:|---|
| Service and edits | 7 | 3 | Commit, typed readback, status, replay refusal and reverse rollback |
| Client and server TLS, certificate reference, TLS virtual | 4 | 1 | Exact parents, explicit certificate and key references, profile membership and context |
| Network | 5 | 1 | VLAN MTU, assigned tag, self IP, route, route domain and automatic membership in domain 0 |
| Port binding | 1 | 1 | Isolated interface 1.1, active speed, explicit tag mode, untagged membership, readiness and raw restoration |

The three service-related groups each used an independent HTTP listener. Across both VEs, 640 requests accompanied changes and 256 requests bracketed idle periods of 15, 20, 25 and 35 seconds. All 896 returned the expected backend on that checkout. The unused-interface exercise required a clean target without a test listener. Its four checks per VE verified management reachability and device state. They do not measure packet forwarding through the new VLAN.

Earlier TLS rehearsals exposed an unrecognized inherited CA setting, followed by intermittent first-request failures. One timeout occurred while waiting for the HTTP response before a commit. The controller refused to proceed or verified restoration. With the temporary schema observer removed, both paired reruns and the no-change idle controls passed. The underlying cause of the intermittent timeouts was not conclusively identified. Every probe has a 2.5 second total deadline and failed probes remain failures.

The first port exercise revealed that a new assignment implicitly activates media and that a recursive listing abbreviates untagged membership. A subsequent attempt on the other VE required emergency rollback before the link settled. The final trial required explicit detailed membership, matching negotiated speed observations, normal receipt restoration and unchanged original running and saved configuration on each device. The helper for emergency cleanup cannot qualify an interrupted run.

## WAF declarations and applied state

The [WAF](evidence/paired-waf.json) and [guard](evidence/paired-guards.json) comparisons covered 180 existing declarations on each original VE. Each VE accepted 62 and rejected 118. Strict native and browser verification rejected all 118 on each. F5BIGIP1 passed all 62 accepted declarations. On the APM and LTM profile, 12 passed and 50 stayed in review. A validation-only result cannot establish that an unprovisioned module can run.

The [first VE](evidence/waf-lifecycle-first.json) and the [second VE on a temporary ASM disk](evidence/waf-lifecycle-second.json) each exercised the following sequence. The second VM used a copy of its own 114 GiB disk. Studio checked the parent snapshot and absence of writes to the original, validated the provisioning commands and inverse, and checked the new module state. The original remained detached throughout the trial.

| Input on a fresh ASM and LTM baseline | TMSH after commit | JSON enforcementMode | Disposition |
|---|---|---|---|
| RC.46 fixture 32 with virtual server and LTM binding | enabled | blocking | Readback matched, seven objects removed |
| RC.46 fixture 44 with the same binding | enabled | blocking | **Mismatch**. The declaration requested disabled. Block this proposal. |
| Explicit creation of a new detached policy requesting disabled | disabled | transparent | Readback matched, new policy removed |
| Fixture 32 again | enabled | blocking | Readback matched, seven objects removed |

Each row had a separate inverse and return to the empty baseline. The engine and MCPD both accepted fixture 44 for validation. Applying and reading it revealed the mismatch. The exact proposal now carries a blocking warning. Edited declarations requesting disabled mode receive a caution. Creating a detached policy does not fix an attached service, prove in-place editing, or demonstrate traffic enforcement. The export checks cover identity and mode. A populated JSON import, publication and complete field comparison with live traffic remain outside the verified controller operations. Offline browser tests include a synthetic populated policy, seven weakened controls, and byte-for-byte JSON restoration.

Earlier attempts exposed a generated Bot Defense profile during the precheck for standalone ASM creation. It was the sole delta from the protected baseline. An isolated recovery linked the interrupted intent and used the verified parent policy lifecycle to restore the exact configuration. The new test verifies the equivalent declaration without staging the create interactively. Product verification already restricts interactive staging to supported LTM commands.

On this build a synthetic TMSH JSON export used the basename under /var/tmp despite the supplied subdirectory. The test now uses an exclusively created random filename, checks identity and mode on the guest, and removes it. The initial synthetic file was matched to its creation time and policy before removal. Neither guest retained a fixture export. The spool can briefly expose mode 0644, so this attended helper must never handle customer data. Subsequent synthetic tests strengthened timeout cleanup without changing the TMSH request.

After the copy trial F5BIGIP2 booted its unchanged original disk with APM and LTM. Studio verified both saved configuration files, readiness, full configuration load, empty service scope, restored host layout and connectivity. The boot identity and recursive running digest changed across the restart. As in the earlier RC.94 restart, the exact cause of the running digest change is unknown. Repeated observations agreed before and after removal of the disposable disk and snapshot. Subsequent comparisons use that fresh baseline.
