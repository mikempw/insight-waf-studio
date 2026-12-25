# RC.91 IPv6 gateways for HTTP and HTTPS

## Trace both backends

Open **Change verification**, choose **Configuration merge** and expand **Trace static routes and SNAT to pool members**. Choose **IPv6** under **Address family**. Start with the standard service, choose **Verify service offline**, then open **Trace a request offline**. Compare both backend paths.

| Example | Member A | Member B |
| --- | --- | --- |
| Standard | Server gateway via /64 | Same server gateway via /64 |
| Host route covers only member A | Server gateway via /128 | No matching exported path |
| Host route overrides the aggregate for B | Server gateway via /64 | Different server gateway via /128 |
| Host route for B uses the client VLAN | Server gateway via /64 | Client VLAN via /128 |
| Omit the backend route | No matching exported path | No matching exported path |

Both VEs accepted all five layouts. Confirm that a path through the client VLAN is intentional. If the export lacks a route, check learned routes and the return path before relying on this service. The offline trace does not send packets.

## Paired appliance findings

Both VEs ran TMOS 17.5.1.6 build 0.0.25. One had ASM and LTM provisioned, the other APM and LTM. The trials used verify-merge on isolated declarations with no interface bindings. The controller checked the inventory around every verification. No configuration was installed.

The [initial predictions](test/rc91-vsix-plan.json) withheld 70 decisions per VE and matched all 26 issued decisions. [Both appliances](test/rc91-ve-matrix-vsix.json) accepted 42 files each, rejected 52 in MCPD and rejected two at syntax checking. Each refusal in the editor has a comparison accepted on both appliances for the same listener type. Review the intended topology before using a comparison. Editing the input invalidates its exact receipt.

| Observed condition | Result | What to check |
| --- | --- | --- |
| Expanded IPv6 address in place of a compressed network | Accepted | Compare numeric network values |
| Same network twice under different spellings or local self IP as router | 01070734 | Keep one route and choose a separate router |
| IPv4 next hop on an IPv6 route or the reverse | 01070750 | Match next hop and network families |
| IPv4 client source on an IPv6 listener | 0107028c | Use the listener’s address family |
| No connected IPv6 self subnet for the gateway | 01070330 | Confirm VLAN, address family and self IP prefix |
| Two nodes with numerically identical addresses | 0107176c | Check the backend addresses |
| Prefix length 129 | Syntax rejected | Use a valid, aligned network |
| Next hop with all interface bits clear | Accepted under verify-merge | Confirm a usable router address. Studio holds this for review |

## Forecast on changed networks

The additional [52 forecasts per VE](test/rc91-vsixcustom-plan.json) were committed before [testing the same files on both VEs](test/rc91-ve-matrix-vsixcustom.json). The names, ports, host addresses, VLAN tags and masks changed. The second group includes /72 and /73 networks and /128 host routes. This tests the rules on different inputs within the same service design. It does not sample arbitrary customer deployments.

| Group | Files per VE | Accepted per VE | MCPD rejection per VE | Syntax rejection per VE |
| --- | ---: | ---: | ---: | ---: |
| Initial | 96 | 42 | 52 | 2 |
| Changed networks | 52 | 26 | 26 | 0 |

All 104 predictions on the changed networks matched in advance. After the updates, the Rust and browser engines agreed with the accept or reject outcome of all 296 observations. The exact diagnostics in the UI come from recorded results. A matching outcome does not establish the ability to predict every diagnostic.

## Rollback checks

Of the 136 accepted observations, 128 passed strict verification with a modeled inverse. Eight with all interface bits clear on the configured gateway remained under review. Even when a structural inverse removes their objects in the model, it cannot authorize deployment. No refused input passed strict verification.

The audit compared 2,640 reports between native Rust and WebAssembly. All 1,244 omissions and 808 attempts to delete a dependency first were blocked. It also checked 156 cases in which the inverse removed a self IP immediately before a route that used it. Each failed at that delete.

Run the following from the repository with the pinned Node, Rust binaries and Chrome test environment.

```sh
node --test test/rc91-vsix*.test.mjs test/rc91-gateways*.test.mjs
node scripts/rc91-gateway-audit.mjs --native --ipv6
node scripts/rc91-extended-index.mjs --native
python test/rc91-vsix-browser.py
```

These results apply to the recorded TMOS build and the two profiles. The static path model does not prove neighbor discovery, actual packet forwarding, availability of a SNAT address, TLS negotiation, HA failover or committed rollback. The two controller recovery holds remain in place.
