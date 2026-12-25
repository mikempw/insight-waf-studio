# RC.91 LTM priority and HTTP service behavior

In **Change verification → TMSH → Compare recorded HTTP traffic**, choose **Normal** or **Fault** and select **Compare offline**. Both examples use the same priority change and undo. The application response differs. Changing the draft invalidates the comparison.

## Paired device checks

The [original forecast](test/rc91-priorityedit-plan.json) at commit 6a4b7a4 preceded the [observations](test/rc91-ve-priorityedit.json). Each VE on TMOS 17.5.1.6 build 0.0.25 received 56 complete transactions across HTTP and TLS on IPv4 and IPv6. Both profiles (ASM + LTM, APM + LTM) agreed. All changes were discarded and the recorded state comparison was unchanged.

| Result per VE | Count | Interpretation |
| --- | ---: | --- |
| Accepted | 40 | Includes 4 incorrect inverses and 4 batches that repair a missing monitor before submission. |
| MCPD rejected | 8 | Four wrong member ports (01020036:3) and four missing monitors (01070022:3). Use the configured port and an existing monitor. |
| TMSH refused command 9 | 8 | Negative priority or minimum active count. Choose a nonnegative value. No MCPD decision was recorded. |

The blind model anticipated possible acceptance in 36 cases and withheld 20. The revised replay flags all 16 refusals and preserves review on the four repaired batches. Replaying known outcomes measures regression coverage. Standalone edits on a reconstructed populated baseline and renamed inputs are local tests only. The accepted value 65536 establishes only this transaction result. No stored value was read back.

Raising B from 5 to 15 and then setting it to 10 is syntactically valid. It leaves B tied with A. All four supplied incorrect inverses fail the offline comparison against the original priority 5. An accepted inverse transaction alone cannot establish restoration.

## Historical service evidence

The [RC.49 capture](test/rc49-traffic.json) came from one IPv4 HTTP service on ASM + LTM. The client address in the reconstruction represents its subnet. The capture omits the precise client address and timestamp. None of these samples came from the new paired checks.

| Successful HTTP requests | Before | After priority change | After undo |
| --- | ---: | ---: | ---: |
| Normal | 40/40 | 16/16 | 16/16 |
| Fault | 29/40 | 0/16 | 16/16 |

The last two full rounds selected A, B and A respectively. Both scenarios had earlier mixed startup rounds. The fault on B returned 503 every time after the change. Stable selection alone cannot establish health. These samples do not qualify current service continuity, TLS, IPv6, HA or committed rollback.

In strict flow input, optional `observations` maps `before`, `after` and `rollback` to arrays of rounds. Each round contains objects like `{"member":"/Common/qa_backend_a:8443","status":200}`. Use null for both fields for an unknown sample. A comparable HTTP service must have one unambiguous active priority member. Two complete matching final rounds are required for stable selection. The comparison retains earlier errors, marks the flow for review and cannot grant deployment.

## Reproduce offline with Node 24

```sh
node scripts/rc91-protocol-index.mjs --check --priorityedit
node --test test/rc91-priority*.test.mjs
node scripts/rc91-priorityedit-replay.mjs --native
node scripts/rc91-priority-traffic.mjs --native
```

The native comparisons require the matching Linux binary. Both original recovery incidents remain open. The [controller reservation](RC91-STUDIO-POLICY.md) serializes participating Studio calls. Live deployment still requires exclusive writer control, incident resolution and a qualified device backend with committed readback and service recovery evidence.
