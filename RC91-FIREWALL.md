# RC.91 firewall policies on LTM services

Open **Configuration merge** and expand **Compare enforced and staged firewall policies**. Choose an example and click **Verify firewall and service offline**. Studio uses a synthetic baseline. The local prediction works without a connection to the lab.

Start with the enforced HTTP example. In **Trace a request offline**, compare clients `192.0.2.8` and `192.0.2.9`. The example admits the first client to the next policy check and drops the second. Select the staged version to compare the trial decision without changing the modeled request path. For HTTPS the example adds Client SSL. In the WAF examples the trace can show the selected ASM policy only when the enforced firewall permits the request to continue. A policy reference cannot tell you whether a particular HTTP payload would be blocked.

## Evidence and limits

Both original VEs ran TMOS 17.5.1.6 build 0.0.25 in standalone mode. The profiles were ASM + LTM and APM + LTM. **Neither profile had AFM provisioned.** The controller ran configuration merge validation and checked the full raw fingerprint after each input. The firewall trace and client traffic are synthetic. No changes were committed. No packets traversed these proposed listeners.

An [earlier AFM traffic exercise](test/rc30-firewall-traffic.json) recorded two sources before enforcement, one during enforcement and two after restoration. It does not bind the proposals below. These tests keep that historical traffic result separate from synthetic request traces.

The [first forecast](test/rc91-firewall-plan.json) was saved before [both original runs](test/rc91-ve-matrix-firewall.json). The [second forecast](test/rc91-filter-plan.json) preceded [the syntax comparison](test/rc91-ve-matrix-filter.json). Each row below gives counts for one VE. The VEs agreed on every result.

| Inputs | Accepted for validation | Rejected by MCPD | Syntax rejected |
| --- | ---: | ---: | ---: |
| 117 services | 64 | 14 | 39 |
| 51 syntax controls | 3 | 0 | 48 |
| **168 inputs per VE** | **67** | **14** | **87** |

The first run had 85 unknown forecasts and 32 predicted rejection risks per VE. The second run had six unknown forecasts and 45 predicted risks. All 91 unknowns per VE stayed under review. Results after tuning on these cases measure regression agreement. They do not establish general MCPD compatibility. A changed inventory, declaration, version or profile cannot inherit a recorded verdict.

## Correcting examples

* For missing enforced or staged attachments (`01070712`), select the declared policy. For a missing rule list (`01020036`), use the declared list.
* A client network of `192.0.2.9/31` returned `010715cb`. The accepted network `192.0.2.8/31` includes both client addresses. Use a host rule to limit access to one client.
* Check the intended action and protocol, destination port, address and mask. A valid declaration can still put the drop rule first or send traffic to a fallback. Confirm both allowed and denied paths.
* Only `accept-decisively` passed. Both `accept-decisive` and `accept decisively` failed parsing. The correct single token worked with staged, enforced and WAF configurations.
* All 66 examples per VE declaring a shared address list failed parsing. Adding braces to entries, references or both did not resolve the issue. The accepted comparisons use a literal host or subnet. This removes the shared update relationship. Check all consumers before making that design choice. A synthetic trace can illustrate a selector even when the complete merge would fail. The earlier [TMSH transaction](test/rc29-afm.json) used a different operation.

Studio offers a comparison only when both recorded profiles rejected that exact input and accepted the alternative. The operator retains the original draft and can inspect the difference. A comparison can change semantics. All firewall declarations remain held for strict verification and live recovery.

## Reproduce offline

```sh
node scripts/rc91-service-audit.mjs --firewall --native
node --test test/rc91-firewall*.test.mjs test/rc88-update-status.test.mjs
python test/rc91-firewall-browser.py
```

The native audit requires the matching Linux executables. It compares the Rust and browser results and checks dependency ordering. The audit restored the modeled object graph in 134 accepted observations. It blocked 644 omitted inverse commands and 150 premature deletions. The 168 synthetic checks with nominal AFM provisioning also remained under strict review. Structural rollback restores modeled objects only. Removing a policy, rule list or address list before its consumers can leave unresolved references. The tests cover omitted inverse commands, premature deletion and restoration of references to existing policies.

## Controller observation

Two initial attempts stopped before the first input. The ASM + LTM software update error counter had increased from two to three. A separate read-only comparison reproduced the archived listing after excluding exactly the status and error count lines. The validation-only diagnostic now recognizes that additional pinned raw state. An unrelated change or another count is still unclassified. Both original journal holds, the raw state comparisons and the production gate remain in force.
