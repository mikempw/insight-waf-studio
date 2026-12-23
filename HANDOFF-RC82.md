# Insight BIG-IP Studio RC.82

## What a customer can verify

Start at **Change verification**. TMSH mode checks typed commands against a temporary model or an imported baseline. A temporary model has assumptions and cannot produce a device-specific recovery artifact. A reversible transaction with no modeled backend now shows a risk block.

Choose **Configuration merge (.conf)** to load the original bigip.conf, then paste or upload proposed declarations. This is an additive merge, so an omitted object remains present. Use TMSH for removals. The review shows modeled object counts, changes, selected before and after values and rollback results. Studio checks the baseline, proposal and undo hashes before allowing a merge undo download. Merges cannot use a partial LTM snapshot for a baseline or be sent through the TMSH comparison button.

The WAF builder checks the current declarative JSON against the original draft. The comparison now detects omitted signature overrides at policy and URL scope, changes to explicit signature settings, and removed URL denials. It shows mode and blocking differences. Changes of URL method, path, protocol or selector type do not inherit the prior override. Review findings require evaluation against the customer's template and signature database. Reversing draft JSON does not demonstrate restoration on a live WAF. The ASM policy attachment example uses an appliance configuration declaration. It does not verify a customer's complete policy JSON, signature database, false positives or traffic.

The optional trusted comparison still accepts scoped TMSH on a configured standalone VE. The separate sandbox replay workflow exercises traffic within its supported scope. General submission of arbitrary module declarations and full WAF drafts for a live dry run is unavailable. No customer configuration is submitted by the offline checks.

## What ran on the two VEs

The original controller verified the pinned pair and archive before and after each run. Both devices ran TMOS 17.5.1.6 build 0.0.25. Scoped state matched the reviewed baseline including the older software update status difference. No configuration was committed, no traffic was sent and no live restoration was performed.

* The ASM/LTM VE accepted 27 verify-merge declarations. The APM/LTM VE accepted two. These 29 distinct examples cover 32 wizard labels. One AAA example substitutes an ephemeral value on the appliance. The browser reports it as a template match. Editing a declaration removes the result. Three of the 29 samples passed the strict offline merge model. The other 26 still require review.
* Each VE accepted 10 further transaction checks. Five forward configurations were paired with five combined teardown batches. Four fixed VLAN tag controls produced the expected rejection. See test/rc82-live.json for the accepted suite and public/merge-examples.mjs for exact inputs.
* The initial ASM/LTM certificate creation passed. The combined deletion failed twice with MCPD 01070295 because a profile without an explicit parent was treated as a default system profile. Setting defaults-from /Common/clientssl on the profile using the existing default certificate and key resolved the combined rejection on both VEs. Rust flags the rejected batch and Studio warns against using the parentless inverse. This evidence is limited to lab references. It establishes neither certificate trust nor handshake behavior.
* The previous wizard matrix had 66 static planning holds plus a discovered DoS task. Five now generate bounded TMSH with modeled inverses. Those cover VLAN MTU, route domain, IPv4 static route, existing client SSL attachment and a lab certificate reference. Static routes require a directly connected self IP and matching VLAN. Of the remaining 62, 29 have a new declaration example and 33 do not. All 67 have a separate declaration check and coverage guidance. No declaration review authorizes a plan.

## Test and installation notes

Branch rc82-wizard-coverage builds on d0d6d15. The final local image is sha256:1c9cfdcb0a84f8d5c4c6e3c6eaff09843bad0a7638d7c681a2d89b8ea07d0cce on http://localhost:8080/. The active WSL container is insight-studio-rc82-studio. It uses a separate copy of the volume. The script /home/mike/insight-rc82-ui/final.sh accepts rollback to the earlier RC.82 installation. The preceding update.sh can roll that installation back to RC.81. Each switch preserves later edits in its separate volume. Neither affects the appliances.

Checks completed on 2026-12-23 included 425 Rust offline tests, 41 replay tests, 662 standard Node tests and 52 privileged tests including the six skipped under the regular account. Two WebAssembly builds matched byte for byte. The container smoke test, Git loopback drift check, upgrade and synthetic restore drills passed. Chrome exercised the 17 typed models, 39 exact recorded matches, all 67 declaration panels, WAF comparisons and all five guided workflows on desktop and mobile. The tests confirmed that editing a recorded declaration clears its result. The installed files and rendered home page matched the tested source. The browser test for the WSL policy fixture now waits for readiness before navigation.

Run the following from WSL with the original npm and Rust caches, Node 24 and the prior Git history.

~~~bash
cargo test --locked --offline --manifest-path offline/Cargo.toml
cargo test --locked --offline --manifest-path replay/Cargo.toml
node --test test/*.test.mjs
node test/rc61-upgrade.mjs --rc81
node test/rc81-operations.mjs
node --test test/rc60-git.integration.mjs
node scripts/rc82-preflight.mjs
~~~

The preflight returns 1 on a hold and 2 on unavailable or inconsistent evidence. For a new attended verification use the pinned controller preflight in [RC80.md](RC80.md). Run merge-rc82-asm and merge-rc82-apm on their respective provisioning profiles, then network-rc82 and additions-rc82 on both. Use drift-rc73 before and after each suite. Stop on any mismatch. Store compact tool results without trailing whitespace in three separate private directories in collection order. Merge names are merge-asm,ltm.json and merge-apm,ltm.json. The two transaction suites each use editor-asm,ltm.json and editor-apm,ltm.json. Run node scripts/rc82-evidence.mjs with the three absolute directories in that order within an hour. Inspect the public projection before committing. File checks and pins do not authenticate an independent observer.

## Production gate

The original journal reports 16 entries, two pending quarantines, no dispositions and no active reservation. The archive matches. TRUST_POLICY_MISSING is the first blocker. Independent custody and the broker endpoint are absent. Keep the original journal and both holds. The outstanding gates also include actual restoration, HA continuity, historical drift, exclusive writer ownership, multi-host recovery, independent review and customer identity and Git provider qualification. A VE cannot prove vCMP hardware behavior. The previous iRules LX workspace trial persisted after discard, so no new live workspace trial was sent. The release remains blocked for production.
