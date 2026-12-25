# RC.91 DNS and HTTPS services with AFM and WAF

## Trace an intended client path

In **Configuration merge**, expand **Follow DNS to HTTPS through firewall and WAF policies**. Start with the shared firewall policy and select **Verify edge service offline**. Compare the two source addresses on DNS over UDP, DNS over TCP and the web virtual server. The two DNS traces describe listeners. Neither trace selects a site or predicts an answer. An A record carries no port, and a resolver and a web client can have different addresses.

* Reverse the rule order. A drop before the client exception prevents a match even when merge verification succeeds.
* Stage the policy. A matching staged rule does not enforce a drop. Review the active policy separately.
* Remove client TLS. A web security action may still be selected for plaintext. Port 443 alone cannot terminate TLS.
* Compare the shared policy restricted to port 443 with the policy restricted to 53. The same client can reach one listener while the firewall drops the other path.
* Choose **Private addresses** to try synthetic RFC 1918 examples. Check the size of an allowed network before broadening an exception. The standard alternative restores the example topology. Confirm it matches your intent before copying it.

## Paired merge validation

The two sandbox VEs ran TMOS 17.5.1.6 build 0.0.25 with ASM and LTM on one and APM and LTM on the other. Neither ran AFM or GTM as a provisioned service. The checks used the complete merge declaration in validation-only mode. Monitored inventories matched before and after each trial. The responses establish parser and MCPD observations in these inventories. They cannot establish DNS answers, firewall enforcement, WAF blocking, origin responses or recovery on a running TMM.

| Frozen forecasts and observed outcomes | Inputs per VE | Accepted per VE | MCPD rejected per VE | Syntax rejected per VE | Initial unknown across both | Initial disagreements across both |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Shared services](test/rc91-edge-merge-plan.json) · [receipt](test/rc91-ve-matrix-edge.json) | 74 | 38 | 33 | 3 | 90 | 4 |
| [Private networks](test/rc91-private-merge-plan.json) · [receipt](test/rc91-ve-matrix-private.json) | 51 | 27 | 21 | 3 | 72 | 0 |
| [Listener order](test/rc91-bindings-merge-plan.json) · [receipt](test/rc91-ve-matrix-bindings.json) | 34 | 22 | 12 | 0 | 10 | 34 |

The original forecasts had 172 undecided outcomes, 38 disagreements and 108 correct decisions. After correction, the Rust and WebAssembly forecasts agree with all 318 recorded outcomes on replay. These are regression results for these particular examples. Every accepted case still requires review.

### Check all attached policies

With HTTPS first in the file, both VEs rejected a missing firewall reference on that listener with `01070712`. Both accepted missing references on one or both later DNS listeners. With UDP DNS first, both rejected a missing policy there and accepted the same missing web reference. Changing the absent name, splitting the endpoints or staging the policy did not resolve the discrepancy in the measured examples. We did not establish the internal cause or check effective policy on a running service.

Studio checks each listener independently and flags every unresolved binding with `AFM_POLICY_REFERENCE`. Restore the correct reference on each affected listener or supply its missing policy. Reordering the file leaves the configuration unsafe.

### What the checks exposed

* Both VEs rejected a missing web firewall policy, missing WAF policy, missing origin, invalid listener transport and unresolved GTM dependencies. Missing origins produced either `01020036` or `01020056` on the same text. Studio preserves both responses.
* Both accepted a reversed destination range from 443 down to 53. The traffic model keeps the range unresolved. Set bounds in ascending order and confirm that all intermediate ports are intended.
* Both rejected the client selector `10.71.6.8/24` with `010715cb`. Use `10.71.6.8/32` for a single host or `10.71.6.0/24` for the subnet. Both alternatives were accepted. The parser rejected a prefix length of 33. Both accepted `0.0.0.0/0`, including the restricted client.

### What was exercised offline

The browser tests cover 125 examples, each with two source addresses across HTTPS and both DNS transports. Sixteen additional synthetic controls exercise unresolved paths, overlapping listeners and source scope. The other 34 declarations isolate listener bindings in the validation harness.

The rollback rehearsal removes the 16 new objects in dependency order. All 174 accepted observations returned to the modeled baseline structurally. The native and browser reports agreed in 696 comparisons. All 2,784 omission checks and 264 premature dependency deletions failed as intended. For each accepted input and each profile, the tests omit each deletion in turn. They also attempt to remove each of 12 dependencies first in every standard service. The original model allowed premature DNS profile deletion and could show a structural match. That deletion now fails and later commands are skipped. Structural matches retain review and cannot qualify committed restoration.

### Reproduce without device access

```sh
node --test test/rc91-edge-*.test.mjs test/rc91-sites-recovery.test.mjs test/rc91-extended.test.mjs
node scripts/rc91-matrix.mjs --wasm edge private bindings
python test/rc91-edge-ui-browser.py
```

Use the repository browser test environment for the Chrome run. Keep edited inputs separate from the exact recorded examples. The verification scope excludes unmeasured syntax and other TMOS releases.
