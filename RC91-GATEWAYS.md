# RC.91 routed HTTP and HTTPS services

## Trace a request

Open **Change verification**, choose **Configuration merge**, then expand **Trace static routes and SNAT to pool members**. Try the standard HTTP service and select **Verify service offline**. In **Trace a request offline**, compare the paths from the outside VLAN to the two pool members. Use the HTTPS group to compare a client SSL listener with the same backend layout.

| Service example | Static path to A | Static path to B |
| --- | --- | --- |
| Standard | Server gateway | Server gateway |
| Mixed | Connected server subnet | Server gateway |
| Route covers only A | Server gateway | No matching exported route |
| Separate gateways | Primary gateway | Second gateway |
| More specific route for B | Primary /24 | Second /25 |
| More specific route through client VLAN | Server gateway | Client VLAN, check intended one-arm topology |
| No backend route | No matching exported route | No matching exported route |

A route missing from an export does not establish what is in the running forwarding table. A more specific configured route can also direct just one member toward a different next hop. Check the server subnet, VLAN, monitor and backend return path. With Automap, verify which source address the device actually uses. Without translation, check that replies to the original client traverse the BIG-IP.

## What the appliances established

Both standalone VEs ran TMOS 17.5.1.6 build 0.0.25. One had ASM and LTM provisioned, the other APM and LTM. Both checked the same complete service files using validation-only merges. No data ports were assigned to these VLANs. The controller compared device inventories before and after each check. Neither the test code nor the editor applied these configurations.

In the [first 72 files](test/rc91-ve-matrix-gateways.json) each appliance accepted 36 and rejected 36. The [initial forecast](test/rc91-gateways-plan.json) left ten decisions open per profile and incorrectly predicted four rejections per profile. Both VEs accepted the tested /24 network and broadcast addresses as next hops. The revised predictor distinguishes merge acceptance from a usable unicast gateway. Those examples retain strict review. Both appliances also accepted a missing backend route, partial route coverage and restrictions excluding the sample client.

| Observed rejection | Diagnostic | Comparison to review |
| --- | --- | --- |
| Duplicate destination or a self IP used as its own gateway | `01070734` | Use one route and a different router on the directly connected subnet |
| Gateway outside connected subnets, missing server self IP or wrong server mask | `01070330` | Confirm the self IP, mask and next hop together |
| Host bits in the route destination | `01070287` | Use the aligned backend network |
| Route duplicates the connected client subnet | `01070353` | Check the intended remote prefix |
| Missing VLAN reference on self IP or listener | `01070277` or `01070335` | Restore the VLAN or correct the reference |
| Duplicate tag in this layout | `01070337` | Choose tags consistent with the intended segmentation |

The editor compares each rejection with a complete declaration accepted by both appliances, keeping the HTTP or HTTPS listener type. Verify that the alternative meets the network design before adopting it. Changing input bytes invalidates the exact appliance result. Advisory output for an edited, recognized service stays separate from recorded evidence.

## Changed networks and self IP defaults

A [second forecast](test/rc91-gatewaycustom-plan.json) changed object names, network prefixes, VLAN tags, addresses and ports. Each appliance [accepted 22 files and rejected 18](test/rc91-ve-matrix-gatewaycustom.json). All 68 issued predictions matched. The model initially withheld 12 decisions covering the six declarations per VE with one or both self IP service settings omitted. Both appliances accepted them. Studio retains strict review and asks the operator to confirm the intended service access. An omitted setting does not prove that access is disabled.

Across both trials, the revised advisory matches all 224 observed decisions on 112 distinct configurations. Results after tuning are regression measurements. Of the 116 accepted observations, 96 passed modeled configuration and rollback checks. The remaining 20 restored only the modeled objects, with unresolved gateway usability or implicit self IP settings. All 108 rejections remained blocked.

## Rollback order

Remove each dependent static route before removing the self IP that supplies its next hop, then remove the unused VLAN. Previously the offline replay could report restoration after deleting a required self IP first. The verifier now marks the offending step with `ROUTE_DELETE_ORDER`. The offline audit checks 1,048 omitted commands, 632 premature deletions and 120 targeted self IP and route order changes.

## Reproduce offline

Use Node.js 24, the pinned reference verifier and matching Rust release binaries. Set CARGO_TARGET_DIR to the native validation build directory when necessary. For the browser check install Playwright and set BROWSER to the Chrome executable.

```sh
node --test test/rc91-gateways*.test.mjs
node scripts/rc91-extended-index.mjs --native
node scripts/rc91-gateway-audit.mjs --native
python test/rc91-gateways-browser.py
```

The static model cannot observe learned routes, actual next-hop availability, active HA ownership, traffic delivery, certificate negotiation or live rollback. A modeled pass never enables deployment.
