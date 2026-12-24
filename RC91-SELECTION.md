# RC.91 listener validation and request traces

## What to try

Open **Change verification**, select **Configuration merge** and expand **Compare two virtual servers**. The default places the two virtual servers on the same destination with separate source networks. Select **Verify listener pair offline**. In **Trace a request offline**, try TCP to 198.51.100.91 port 443 from 192.0.2.25, then 192.0.2.210. The modeled pool changes from A to B. The before view uses the original baseline. The after view uses the proposed state. A failed merge cannot supply a valid after view.

Choose **Address and service port** and the same address and port on both listeners. Both VEs reported `01070333`. In the review, **Compare a lab alternative** checks separate ports without replacing the original. Alternatives can change the clients or traffic a service matches. Inspect the differences and evaluate your intended behavior before using an example.

## What the appliances established

On 24 December 2026 the two original sandbox VEs, TMOS 17.5.1.6 build 0.0.25, each ran the same 100 validation-only merges. The [original forecast](test/rc91-selection-plan.json) preceded the [paired results](test/rc91-ve-matrix-selection.json). The recorded configuration checks showed no change. Each example contains two virtual servers, pools and nodes. The VLAN cases add two VLANs with no physical interfaces.

| Outcome per VE | Count | Corrected strict result |
| --- | ---: | --- |
| Accepted with a verified modeled inverse | 52 | PASS |
| Accepted with a structural rehearsal only | 21 | REVIEW |
| Duplicate listener, 01070333 | 22 | FAIL |
| Source host bits, 0107166e | 3 | FAIL |
| Destination host bits, 01070348 | 1 | FAIL |
| Invalid /33 source prefix | 1 | REVIEW with rejection forecast |

Per device the original engine had 27 unknown forecasts and one false pass. Its source check skipped the address when a route domain preceded the prefix. The corrected check separates that qualifier before testing the host bits. The strict listener comparison now handles identical contiguous IPv4 network masks and more VLAN exclusion conflicts for this release. The advisory for overlapping accepted pairs is restricted to simple lab examples. No advisory clears a rollback hold.

The corrected forward forecasts matched all 200 recorded outcomes on replay. This is a regression result after using the observations to improve the model. All 27 rejected inputs have an alternative accepted on both profiles. The test checks the original and alternative by exact digest. The 104 strict passes across the two inventories passed inverse replay. Omitting one inverse line at a time blocked all 800 incomplete scripts. All 42 accepted reviews remain blocked. The CLI and browser worker agreed on 1,104 strict reports and 126 additional rehearsal reports.

## Live deployment limits

The request trace models configuration. It sends no packets and cannot measure TMM precedence, persistence, health or service recovery. In particular, a narrower client match can compete with an exact port. The trace warns about that choice. Confirm the actual listener and pool with traffic in a qualified sandbox.

The original journal still has two quarantines and zero dispositions. Neither historical recovery plan is available. A Studio reservation excludes competing Studio sessions only. The fixed QA priority adapter still needs an authorized channel that enforces exclusive access at commit. These checks did not commit changes, exercise live undo, close any of the 73 earlier recovery reviews or qualify a production operation.

## Reproduce from the checkout

Use the pinned Node 24 environment. The native audit also requires the Linux strict executable and the release build of studio-validation in CARGO_TARGET_DIR. Set BROWSER to Chrome for Playwright.

~~~sh
node scripts/rc91-matrix.mjs --wasm selection
node scripts/rc91-service-audit.mjs --native --selection
node --test test/rc91-selection*.test.mjs
python test/rc91-selection-browser.py
python test/rc91-flow-browser.py
~~~

These commands replay the recordings offline. The appliance trial is separate.
