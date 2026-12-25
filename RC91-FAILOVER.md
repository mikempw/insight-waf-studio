# RC.91 DNS site failover

## What to try

In **Change verification → Configuration merge → Follow DNS sites to an HTTPS service and compare failover**, choose **Site failover over UDP and TCP**. Verify the two-site service, open **Trace a request offline** and compare the same query over UDP and TCP. Try east offline, both offline and health unknown. A web listener on the east address does not establish whether the west site offers the same service or WAF protection.

The trace considers a literal A Wide IP and one global-availability pool. It requires two distinct monitored endpoints on the same service port, separate datacenters, member orders 0 and 1, a prober declaration and a matching DNS listener. It uses supplied availability in preference order. A tied rank, a repeated host, a missing dependency, another selection mode or an unknown health state cannot establish a candidate. Both members offline is a separate result. The service port identifies the monitored endpoint. DNS A responses contain only the address.

For a single Rust flow request, use the full member paths in the configuration. This example simulates an east outage.

```json
{
  "source": "192.0.2.53",
  "destination": "203.0.113.53",
  "protocol": "udp",
  "port": 53,
  "dns_query": {
    "name": "site91.example.invalid",
    "health": {
      "/Common/site91_east_host:site91_east_service": "offline",
      "/Common/site91_west_host:site91_west_service": "available"
    }
  }
}
```

## Comparing earlier traffic

The [RC.41 record](test/rc41-sites.json) contains three monitor samples and 24 answers on TMOS 17.5.1.6 build 0.0.25. [The replay](scripts/rc91-failover-history.mjs) checks the retained record and the lab commands independently. It translates the eight GTM objects and uses two modeled DNS-profile virtual servers for the old VLAN-bound listeners. The archive contains no digest linking the complete applied configuration to those answers. It does not identify a transport per answer.

| Recorded east health | Recorded west health | Recorded replies | Modeled candidate |
| --- | --- | --- | --- |
| Available | Available | 8 east | East |
| Offline | Available | 8 west | West |
| Available again | Available | 8 east | East |

Both modeled transports reproduced the three choices. Each reply is counted once. Reversing the preference changed both healthy phases for each transport and left the outage choice unchanged. This is a historical comparison only. The model cannot establish live monitor state, cache behavior, failover time or application delivery.

## Fresh paired checks

Each original VE ran validation-only merges on TMOS 17.5.1.6 build 0.0.25. The two profiles reported ASM with LTM and APM with LTM. Neither reported provisioned GTM. Both sets of checks finished with unchanged configuration, allowing the recorded software update status difference. These observations cover file acceptance, not operational DNS services.

| Trial | Files per VE | Accepted | MCPD refusal | Syntax refusal | Input refusal |
| --- | ---: | ---: | ---: | ---: | ---: |
| [DNS, HTTPS and WAF](test/rc91-ve-matrix-failover.json) | 66 | 36 | 21 | 6 | 3 |
| [Alternate addresses, names, ports and TTL](test/rc91-ve-matrix-failmore.json) | 30 | 15 | 9 | 6 | 0 |

Before revision, the predictor abstained on 42 of 192 observations. [The revised model and forecasts](https://github.com/mikempw/insight-waf-studio/commit/62f631cd7c52456f080c0e2eb67fa367b8c2a130) preceded [the second trial results](https://github.com/mikempw/insight-waf-studio/commit/5d0c4b05dcbc1f6c4dc5ea036d6f4ed91a1f04b0). All 60 blind comparisons matched. All 192 match on replay. This does not establish accuracy outside the measured grammar and profiles.

* The VEs accepted gaps in the member ranks, duplicate members, tied ranks and missing monitors. Only use the modeled preference with distinct members at ranks zero and one and explicit monitors. Verify the effective configuration separately.
* Use `member-order` on each A pool member. The VEs rejected `order` there, even though it appears in the Wide IP pool binding. A negative order failed input validation. Both VEs also rejected the empty address block on the prober.
* Check the referenced monitor (`01070022`), host and virtual server (`01070226`), pool (`01070233`), data center (`01070189`) and DNS profile (`01020036`). Every refused example has an accepted same-service comparison. Confirm the intended change before adopting it.

## Reproduce

Two clean Rust builds reproduced the same browser worker. An earlier incremental build had a different digest. The frozen candidate retains the original digest so the audit can check the final predictions against the exact pretrial predictions.

The [offline audit](scripts/rc91-failover-audit.mjs) compares the original forecasts, new predictions, scenario outputs and structural reversals. Run with Node 24. For native comparisons place the matching Linux binaries at `offline/bin/linux-x86_64/bigip-offline` and `${CARGO_TARGET_DIR:-offline/validation/target}/release/studio-validation`. The Chrome test needs Playwright and `BROWSER` set to the browser executable.

```sh
node --test test/rc91-failover-ui.test.mjs test/rc91-failover-audit.test.mjs
node scripts/rc91-failover-audit.mjs --native
python3 test/rc91-failover-browser.py
```

The 924 offline query traces produced 324 candidate sites, 108 scenarios with both members offline and 492 unresolved choices. All 102 accepted observations restored the modeled object set under review. The checker blocked 1,298 omitted steps and 504 premature deletes. These structural checks cannot prove a committed rollback. Both historical recovery holds remain active.
