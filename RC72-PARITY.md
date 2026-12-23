# RC.72 offline service state comparison

The [parity regression](test/rc72-parity-integration.mjs) checks the [RC.63 service transactions](test/rc63-services.mjs) and [RC.70 independently edited services](test/rc70-inverse.mjs). Run it from the repository root on Linux or WSL with Node 24 and the current release build installed at `offline/bin/linux-x86_64/bigip-offline`.

~~~sh
node --test test/rc72-parity-integration.mjs
~~~

## Evidence

All four IPv4 and IPv6 HTTP and TLS cases passed locally. Each case uses the strict Rust CLI targeting TMOS 17.5.1.6. The comparison uses declarations written separately from the command generator, including the unchanged global settings, VLANs, self IPs, nodes, pool and virtual server. The test supplies the declaration listing to the [Rust postchange check](offline/src/lifecycle.rs), which compares the complete parsed state. It separately compares model fingerprints between transactions.

- Across 20 pre-cleanup comparisons, the edit matched the independently constructed priority 15 service. Both inverse paths returned exactly to the priority 5 setup model. The edited and original models differed.
- Across eight negative comparisons, a syntactically valid inverse setting priority 6 could still generate a package with a working full teardown. Comparison against the original priority 5 declaration failed with one protected conflict at the pool. The CLI blocked the result and withheld rollback verification.
- All 20 cleanup sequences returned no net model changes. The check takes place after the intermediate state comparisons because teardown removes the evidence of a wrong priority.

These are synthetic model results. A matching comparison still requires review. The test does not contact an appliance or verify runtime behavior, availability, service restoration or HA.
