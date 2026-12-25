# RC.91 access policies on HTTPS services

Open **Configuration merge** and choose **Check access policies on an HTTPS service**. The selector includes APM with an HTTPS listener, the same service with a source restriction and a return-only HTTP request iRule, and an HTTPS service with an LTM policy that references WAF. All use synthetic endpoints.

The default example has exactly one fallback, to Deny. It has no login or Allow branch. A pool with available members cannot prove that a user can reach the application. **Trace a request offline** separates configured access branches from the listener, policy, pool and WAF attachment. An empty policy has no explicit path. Missing UI dependencies, unsupported graphs, ambiguous definitions and attached iRules leave the access result unresolved. Studio never executes Tcl, submits a login or queries an identity provider during this trace.

## Paired validation

The two VEs ran TMOS 17.5.1.6 build 0.0.25 on ASM + LTM and APM + LTM respectively. The controller compared scoped state before and after the validation-only merge trials. Neither appliance had both APM and ASM provisioned together.

| Set | Inputs per VE | Accepted | MCPD rejected | Warnings |
| --- | ---: | ---: | ---: | ---: |
| [Initial declarations](test/rc91-ve-matrix-access.json) | 63 | 6 | 57 | 0 |
| [Customization comparisons](test/rc91-ve-matrix-accessfix.json) | 24 | 15 | 9 | 0 |
| [New names, ports and dependency order](test/rc91-ve-matrix-accessprobe.json) | 60 | 27 | 30 | 3 |

The [initial forecast](test/rc91-access-plan.json) left 84 observations unknown and misclassified six no-log cases as warnings. MCPD rejected them with 010713cf. The [second forecast](test/rc91-accessfix-plan.json) abstained on all 48 observations. The [third forecast](test/rc91-accessprobe-plan.json) left 48 observations undecided on the APM profile. The first implementation recognized APM_BASELINE but missed APM_PAIR, a diagnostic for a policy outside the strict rollback model. The advisory now handles both while preserving strict REVIEW. All 72 decided predictions in the third trial matched on first comparison. After the changes, Rust and WebAssembly agreed with all 294 recorded outcome classes on replay. The samples share a small set of graph shapes. They do not measure accuracy on arbitrary access policies. The third set remains test-only.

Across the 42 accepted selector observations, ordered removal restored the local object list. All 414 single omissions and 33 early removals failed. Rehearsal cannot qualify restoration of policy state or access sessions on an appliance.

## What changed the result

* In all three groups the original Deny declaration with a modern logout group returned 010713cf. Changing only the logout source to standard produced an accepted comparison on both VEs. Choosing English, the LTM access type or both without the other profile groups still failed. A full profile with five separate customization groups and the modern Deny group passed. This isolates tested combinations without claiming that every group is necessary.
* Both VEs also accepted an empty policy and a Deny agent naming an undeclared logout group. Neither is offered as a repair. The UI keeps the original draft, shows the standard-source example beside a rejection and warns that other settings can differ. All 66 rejected selector examples have a separately accepted comparison in their service group.
* After switching to the standard source, the wrong start item produced 01071130 and the wrong default ending produced 01071925. A profile without explicit logging produced a default log setting warning. In the original set the same three variations returned 010713cf. Verify a corrected draft again because the first rejection can hide additional diagnostics.
* No configuration in this trial proved login, access enforcement, WAF operation, traffic delivery, failover or live rollback. The two incident holds remain in force.

## Reproduce

Use Node 24 with the pinned native reference build. For Chrome set BROWSER to its executable and install Playwright. All checks below use local inputs.

~~~sh
node scripts/rc91-matrix.mjs --native access accessfix accessprobe
node --test test/rc91-access-*.test.mjs
python test/rc91-access-browser.py
cargo test --locked --manifest-path offline/Cargo.toml --test rc91_access_flow --test rc91_access_recovery
~~~
