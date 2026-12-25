# RC.91 paired DNS, HTTPS and WAF validation

## What the configurations test

Each declaration combines GTM data centers, monitored service endpoints, a GTM pool and Wide IP, DNS query listeners, a web virtual server, two application pools, LTM routing and an ASM policy. The three layouts put routing and ASM in one policy, split them into two policies, or match a hostname. Each appliance checked each **complete** declaration with a validation-only merge on TMOS 17.5.1.6 build 0.0.25.

In Change verification choose configuration merge, then **Trace a domain to HTTPS routing and WAF policies**. Compare the standard example with a different hostname or destination port. Both declarations can pass an appliance merge. The request trace checks the hostname, address and service port separately because a syntactically valid publication may direct clients away from the modeled service. DNS A records carry an address, not a service port. The port check compares the configured GTM service with the local listener.

The control cases include missing dependencies, wrong transport and profile contexts, conflicting listeners, incorrect forwarding actions and incomplete ASM selection. A missing unconditional ASM action returned `0107172c` on both profiles. The UI offers an exact accepted alternative within the same policy layout for every rejected primary example. The original remains available for comparison. Editing the text or baseline breaks the link to the exact result.

## What changed after measuring

The [original forecast](test/rc91-dnswaf-plan.json) left 41 of the 96 inputs undecided per profile. It also predicted rejection for the hostname draft in both profiles. [Both appliances](test/rc91-ve-matrix-dnswaf.json) accepted the declaration. Studio now distinguishes acceptance from publication. A draft, inactive policy, transparent policy or absent TLS termination warrants investigation even when the configuration loads.

The Rust advisory checks the linked objects in the complete service. The strict engine retains review or failure, including when the advisory predicts acceptance. The strict rollback model also detects removing a forwarding pool before removing the policy that selects it. Every structurally reversible example remains blocked for deployment.

## Results on each VE

| Trial | Declarations | Accepted | Rejected | Current prediction disagreements |
| --- | ---: | ---: | ---: | ---: |
| Primary | 96 | 39 | 57 | 0 |
| Changed names and endpoints | 24 | 12 | 12 | 0 |

The second trial changed the names, addresses, ports, hostname and request path. The [predictions](test/rc91-dnswafcustom-plan.json) were committed before the [second appliance comparison](test/rc91-ve-matrix-dnswafcustom.json). All 48 of those predictions agreed without retuning. Across both trials, both VEs returned the same acceptance decisions and rejection codes. The 240 observations represent 120 distinct configurations. Replaying the first trial after tuning measures regression coverage.

## Reproduce without contacting an appliance

Use the pinned workers and the frozen reference CLI described in the repository handoff. Run from the project root with Node.js 24.

```sh
node --test test/rc91-dnswaf*.test.mjs test/rc91-sites-recovery.test.mjs test/rc91-extended.test.mjs
node scripts/rc91-extended-index.mjs --native
python test/rc91-dnswaf-browser.py
```

The native comparison requires the release build of studio-validation. Set CARGO_TARGET_DIR to its target directory. The browser test requires Playwright and the BROWSER environment variable set to the Chrome executable. These commands check recorded evidence locally.

## Limits

The VEs reported ASM with LTM and APM with LTM. Neither profile had GTM provisioned. Successful verification of a merge does not prove DNS answers, monitor health, TMM forwarding, TLS negotiation, WAF blocking or restoration on an appliance. These runs made no configuration commits. The [original recovery reviews](RC91-RECOVERY-REVIEWS.md) and production holds remain separate.
