# Application workspace

Open **Publish an application** to start a draft, or **Import BIG-IP configuration** to inspect an existing service. The application wizard is available in the connected and standalone editions. The original network, module planning, WAF authoring and raw verification tools remain available from the workspace.

## Try the complete offline path

1. Give the application a short name such as `store`. Set the owner, environment, audience and application type. The hostname describes the request. DNS records and exposure rules require their own changes.
2. Choose a listener, for example `192.0.2.10` on port 80. Add backends `192.0.2.21` and `192.0.2.22` on port 80. Choose a monitor and balancing method. Check the simulated client and request path. Technical view adds a client port and HTTP method. Explicit method handling may require extra review.
3. Optionally enable client TLS and choose an existing client SSL profile. The default frontend port switches to 443. A certificate and key must already be valid on the target. WAF, access, firewall and DoS requests appear in the exported plan and prevent partial approval. Use the WAF policy builder for policy authoring.
4. Choose **Offline simulation**. An empty model suffices for a new service. For a conflict check against real objects, load a local UTF-8 bigip.conf with its TMOS 17.5.1.6 header. The file limit is 32 MiB. Git settings describe a proposed review, including provider, branch, directory, credential method and reviewers. The wizard does not store credentials, publish a branch, open a pull request or enforce remote approvals.
5. Choose **Verify offline**. The browser runs strict WebAssembly checks on the generated batch and checks the modeled client route and rollback. Inspect the dependency diagram and expand the command preview. Expert view also exposes the delivery JSON and verification report. Changing any setting invalidates previous results.
6. Review the simulation, inspect the inverse, and select **Approve simulation**. Export the review plan and keep the rollback commands with it. Simulation approval never authorizes a device change.

A single backend produces a redundancy finding. Use **Fix redundancy** to add another backend and recheck. A custom HTTP health path generates a monitor, but its response requires real service checks. Offline traffic checks model configuration decisions. They send no packets and cannot establish current health or policy behavior.

## Work with existing applications

Choose **Modify an application** and **Explore sample inventory**. Search for `shop`, expand dependencies, then add a backend such as `192.0.2.33`. The resulting change adds a node and a pool member. Inspect the generated rollback to see the original member list restored. Shared pools need additional traffic review.

The inventory projects explicit, partition-qualified virtual servers and selected dependencies from one file. Editing requires a TCP listener with a supported IPv4 address, a resolved pool and named IPv4 members. Unknown values are left unverified. **Compare configurations** compares the displayed fields and references. It does not compare the contents of referenced profiles, rules or policies. Files and drafts stay in memory in this tab until cleared or closed. Store any exported configuration or review plan securely.

## Target verification

Use [the connected controller guide](STUDIO-DEPLOYMENT.md) for service enrollment and execution. The new wizard reuses the existing typed transaction checks. A target review is offered only where the operation fits the existing grammar and the applicable gates. New multi-member changes, membership additions and advanced pool options are offline planning features. HA, canary and rolling plans describe delivery order only. Use a supported transaction for the trusted VE handoff. The evidence for the existing live adapter is unchanged.

## Regression checks

Run `node --test test/application-model.test.mjs` with Node 24. Native comparison runs when the matching verifier is installed. Run `python test/applications-browser.py` with Playwright and Chrome or Chromium. Set `BROWSER` to the Chrome executable if needed. The browser test packages the standalone build, serves it on loopback, and exercises desktop and mobile views. It can also run against a disposable connected server via `APPLICATION_TEST_URL`. Use a trailing slash. No appliance credentials are needed.
