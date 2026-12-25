# RC.91 transport and TLS checks

In **Configuration merge**, open **Compare HTTP/2, OneConnect, FastL4 and TLS profiles**. Choose where TLS terminates, then select the transport and application profiles. The preview shows the IP protocol separately from the attached profile. **Traffic comparison** opens a separate example for an accepted configuration that still needs review. The original decision stays visible.

## What the appliances accepted

The two sandbox VEs ran TMOS 17.5.1.6 build 0.0.25. One had ASM and LTM provisioned, the other APM and LTM. Both checked the same synthetic configurations without committing them. The reported inventories matched before and after each trial.

| Set per appliance | Accepted | MCPD rejected |
| --- | ---: | ---: |
| [TCP, UDP and FastL4 across four TLS directions](test/rc91-ve-matrix-fastpath.json) | 41 | 55 |
| [Mixed profiles, persistence and stock SSL controls](test/rc91-ve-matrix-fpcontrol.json) | 18 | 50 |

In the first set, clear FastL4 over TCP with HTTP passed on both devices. Adding OneConnect to that combination failed. In the tested FastL4 examples, adding client or server TLS failed. With a standard UDP profile and TLS, both devices accepted the five tested arrangements without HTTP/2 in each TLS direction. They rejected the client HTTP/2 example in each of those groups.

The second set exposed a false pass. A UDP virtual with both UDP and FastL4 profiles failed on both appliances. Attaching just FastL4 to the clear UDP listener passed. Splitting TCP and FastL4 across the two sides of a listener also failed in all four TLS arrangements. Each of the 105 rejections across both sets has a separate example accepted by both VEs with the same TLS direction.

These are configuration results. The UDP service still requires a datagram test. A TCP alternative changes the service protocol and requires support from both endpoints. An HTTP listener that drops HTTP/2 needs its own client compatibility check. A profile trace cannot confirm packet delivery, certificate selection or negotiation.

## Local replay

The [first predictions](test/rc91-fastpath-merge-plan.json) and [additional predictions](test/rc91-fpcontrol-merge-plan.json) preserve what the engines predicted before the VE runs. Across the 328 observations the original forecasts had 56 unknowns and 24 disagreements, including two strict false passes for the same UDP listener. With the revised checks each appliance has 38 strict passes, 21 accepted cases with a traffic review and 105 failures. The reviews include 19 UDP services with TLS and two clear FastL4 arrangements with HTTP. Each has a separate comparison that passed the strict verifier.

The controls use fixed synthetic addresses and profile definitions. An edited input loses its exact appliance match. Separate synthetic tests cover ambiguous profile names, including a client SSL profile that inherits indirectly from a name shared by another profile type. Studio asks for review when it cannot identify the profile reliably. These ambiguity tests have no appliance receipt.

```sh
node scripts/rc91-matrix.mjs --wasm fastpath fpcontrol
node --test test/rc91-h2*.test.mjs test/rc91-probes-replay.test.mjs test/rc91-matrix-evidence.test.mjs
```

The tests replay 118 complete modeled inverses and require a failed restoration on each of 410 single-command omissions. Successful offline replay preserves traffic reviews. Neither trial committed a change or exercised live rollback. Both historical controller quarantines and the [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) remain open.
