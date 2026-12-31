# Studio 1.06 packaged browser test

Run the driver from a source checkout with Python 3, Playwright and Chromium. To select a locally installed Chrome executable, set `BROWSER` to its path. Use trusted 1.06 operator artifacts built from the reviewed source. No Studio account, enrollment, SSH agent, VE address or device credentials are required.

For 1.07 development builds, add `--check-linked-record` to require the APM worked example in Chrome. The test opens both APM forms, checks the separate profile-first inverse and confirms the historical example disappears when checking a draft. Leave this flag off for published 1.06 packages.

Add `--ve107` for the development branch. Chrome checks all nine fixed selections through review eligibility. It also compares seven downloaded configuration files byte for byte with the previews, checks that an invalid name disables download, and verifies that the Link Controller example shows its data center dependency. The DNS listener walkthrough rehearses rollback after each complete lab stage. It checks that the single UDP draft stays separate and cannot use the six-command lab service for deployment. The WAF walkthrough runs the separate policy and service replay in the browser and requires the incomplete attachment to stay blocked. The driver deletes the temporary downloads.

When the two file operations have paired receipts, add `--paired-files` together with `--ve107`. The driver then checks the three additional labels, the actual declaration bytes and inverse at review, and the applicable provisioning guidance. An internal operation ID must never be presented as TMSH.

For the full 1.07 walkthrough pass `--ve107 --check-linked-record --paired-files --carrier-files --fps-files --attachment --link-files --request-files --waft-files --udp-files --wafgraph-files --wafsig-files --ldap-files`. Check for 23 fixed selections, 20 distinct proposals and all 62 wizard tasks. The FPS check requires the exact declaration and the FPS and LTM provisioning guidance. Chrome checks the data center and link declarations, the GTM autosave warning, the link-first rollback and the requirement for nominal GTM and LTM with LC explicitly unprovisioned. The APM check requires the detached reject-only policy, its two items and ending agent, and the four-command rollback. No live service is attached during this walkthrough.

Supply a free port between 18000 and 60000 for each run. Use the path to the extracted **Insight Studio** folder on Windows or **Studio-Operator-1.06** on Linux. From Windows, the Linux and Docker options use the default WSL distribution. On a Linux host they use local binaries. Use `--node /absolute/path/to/node` for Linux if Node 24 is outside PATH. The Docker image must already be local. Use a tag beginning with `insight-controller:` or `insight-studio-controller:`.

```sh
python test/qa-ui106.py windows "C:\packages\Insight Studio" --port 19461
python test/qa-ui106.py linux /opt/Studio-Operator-1.06 --port 19462
python test/qa-ui106.py docker insight-controller:1.0.6 --port 19463
```

The Docker test requires a Linux Docker engine with host networking and runs the operator as UID 1000 without capabilities. Its only bind mount is the read-only QA launcher. If the daemon requires root in WSL, `--wsl-docker-root` selects the WSL root Docker client for this run. This does not change the container UID. For screenshots add `--screenshots /path/to/private/output` using an output path on the browser host. Screenshots use only the synthetic test data. Do not enable browser tracing, network dumps or debug logging while handling the temporary operator token.

## Paired policy and listener walkthrough

At revision 1d31bab the Windows package, Linux checkout and Docker controller image each passed the same Chrome walkthrough. Each covered 62 tasks, 36 typed forms, 23 explicit fixed selections and 20 distinct review proposals. The runs covered administrator sign-in, modeled approval, disabled execution, simulated network reset, service errors, refresh, sign-out and shutdown. The fixed listener check compares the exact UDP command and listener-only inverse. WAF checks cover direct transparent creation, attachment and signature settings. The detached LDAP example checks the fixed preview and removal. These browser runs used simulated deployments. The [controller test](waft107-wizard.test.mjs) drives approval, retention and rollback through MCP with synthetic guest frames and an in-memory journal.

The browser walkthrough never writes to an appliance. The [UDP trial](../UDP-107.md) and [direct policy records](../VE-QUALIFICATION-107.md#standalone-transparent-policy) cover the separate Linux lab runs.

## What runs

The launcher starts the package's own `studio.mjs` on a dedicated loopback port with isolated storage. In this child process only, it redirects the OS home used for controller files to a temporary private directory. The installed application, account UID, permissions checks, plan tools, WASM verifier, Temporal Server, PostgreSQL and worker remain unchanged. The driver reads only the temporary operator token and signs in through the UI.

The walkthrough checks a node limit change, its inverse and simulation approval. It checks the single-backend warning, guided remediation, modeled service restoration and another simulation approval. The real deployment status must show a ready local worker and an unenrolled controller. Browser interception simulates a network reset and a 503 response on two status queries. Each warning must offer recovery through a fresh status request. The browser refuses all other API requests except login, state, status and logout. Sign-out, a clean process exit and removal of test storage are required for success.

No appliance actions are attempted. This test cannot qualify native SSH connectivity, target enrollment, live approval, MCPD acceptance, rollback on an appliance or recovery after host loss. Use the separate attended qualification records for device results. A readiness or cleanup failure is a failed run. Investigate the process and private test files before retrying. Never point the launcher at an active controller home.
