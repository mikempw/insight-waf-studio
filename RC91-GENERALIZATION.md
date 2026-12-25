# RC.91 service variations and blind MCPD comparisons

## Try a custom service

In **Configuration merge**, open **Compare source address translation (SNAT)** and select **Customize object names and endpoints**. Choose an object prefix, three distinct IPv4 addresses, a listener port and a common port for both pool members. Review the generated configuration, then choose **Verify custom SNAT offline**. Use **Trace a request offline** to inspect how the proposed listener and backend fit together. The sample request follows the selected listener.

A different proposal gets its own offline assessment. A recorded result requires identical input bytes, the matching modeled baseline, profile and TMOS build. Changing a port or name cannot transfer the original observation. A matching example still cannot confirm a customer's inventory, address ownership, traffic or rollback.

## What changed in the predictor

The earlier advisory for a two-member service expected particular backend IPs, port 8080 and one of two listener ports. The revised Rust parser checks both node references and addresses, a shared canonical port from 1 to 65535, distinct endpoints, and whether the configured service addresses overlap the translation pool. It evaluates TLS from the profile and context. For example, the presence of port 443 alone cannot establish TLS. The predictor still requires a self-contained service in one of the supported minimal inventories.

The scope includes TCP, HTTP, HTTPS, WAF, APM and combined WAF with APM using the tested persistence settings. The strict verification gate is separate. Studio keeps the rollback hold for an incomplete model even if the advisory predicts acceptance. Addresses in the experiments use documentation ranges. A custom private address can receive a modeled result without acquiring device evidence.

## Experiment design

The [initial commit](https://github.com/mikempw/insight-waf-studio/commit/08f07fb05ce3709a083ef9ac825d0464ae48fa04) freezes the two 72-case catalogs and the [initial predictions](test/rc91-novel-plan.json). The first [paired receipt](test/rc91-ve-matrix-novel.json) contains 84 acceptances and 60 MCPD rejections. The old advisory made 76 correct predictions and left 68 undecided. The updated engine agrees with all 144 observations in replay.

The [next freeze](https://github.com/mikempw/insight-waf-studio/commit/58ab651fc59e30351723b181bfa8c35c5eb44174) records the new Rust and browser model, [holdout forecasts](test/rc91-holdout-plan.json) and [repair forecasts](test/rc91-repairs-plan.json) before either subsequent run. The holdout rotates all three address ranges and changes the object names, listener and backend ports, and option mix. These are new instances of known service patterns. They cannot estimate accuracy on unfamiliar object families, arbitrary configurations, full customer baselines or other builds.

## Results on TMOS 17.5.1.6 build 0.0.25

Each VE saw the same 198 inputs and returned the same outcome for each. This table counts observations across both VEs. The first forecast was recorded before the corresponding trial.

| Set | Observations | Accepted | MCPD rejected | First correct | First undecided | Accepted with strict offline pass | Accepted under review |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [Initial](test/rc91-ve-matrix-novel.json) | 144 | 84 | 60 | 76 | 68 | 40 | 44 |
| [Holdout](test/rc91-ve-matrix-holdout.json) | 144 | 96 | 48 | 144 | 0 | 32 | 64 |
| [Corrections](test/rc91-ve-matrix-repairs.json) | 108 | 108 | 0 | 108 | 0 | 72 | 36 |
| Total | 396 | 288 | 108 | 328 | 68 | 144 | 144 |

There were zero incorrect first predictions. The 68 undecided observations count against first-pass coverage. The updated predictor matched all 396 observations in replay. Each of the 54 distinct rejected inputs has a separate accepted correction on both profiles. The two appliances shared the same software build and used different provisioned module profiles. They are paired checks on the same declarations.

Only validation-only merge checks ran. The before and after inventories matched. No change was committed. Strict offline pass refers to modeled rollback and cannot prove committed restoration.

## What to correct

| MCPD diagnostic | Trigger | Comparison |
| --- | --- | --- |
| 0107163f | A pool reference did not resolve | Point to the existing translation pool. |
| 01071811 | SNAT was selected without a pool | Declare the pool and reference it on the virtual server. |
| 01070147 | The referenced pool was empty | Add a usable translation address. |
| 01070710 | An address was listed twice using implicit and explicit route domain zero | Keep one entry. |
| 01070973 | The selected route domain did not exist | Use the default domain in this example. Confirm intended isolation before choosing a real route domain. |

The [comparison generator](public/rc91-repairs-examples.mjs) changes only the translation settings of each rejected input. The service prefix, listener, ports, pool members and policy attachments stay unchanged. When trying a custom example in the editor, review the alternative and verify it separately. A new translation address needs a check for ownership, usable capacity and return routing.

## Why this does not authorize deployment

The application makes two separate decisions. A forward prediction estimates whether a specific change will pass configuration validation. A production deployment must also preserve availability, detect concurrent changes, restore the earlier state and verify service after restoration.

On the original controller the [incident check](scripts/rc88-incidents.mjs) returned two quarantines, two missing recovery plans and zero dispositions. The [local reservation](RC91-STUDIO-POLICY.md) coordinates cooperating Studio operations. It cannot exclude changes through other controllers or management channels. Neither hold was cleared by these tests.

The [release diagnostic](scripts/release-readiness.mjs) starts with an empty list of qualified operations and production disabled. Nine release requirements are declared in code. Current evidence adds three more holds for historical drift, pending operations and disposition. A passing comparison cannot promote a production adapter.

The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) include 66 modeled stanza restorations and seven cases without prior settings. Each still needs evidence of committed recovery. The [earlier HA exercise](test/rc52-live.json) lost five probes and both guests reported active after resume. This experiment did not test active sessions, traffic, effective SNAT selection, WAF enforcement, failover or live rollback.

For the next deployment qualification, first reconcile the two incidents with independently verifiable recovery evidence and control of competing writers. Then exercise one narrowly scoped change through the production MCP adapter with captured baseline, drift detection, readback, actual traffic checks, rollback and independent comparison of restored state. Preserve failed runs and repeat under controller loss and HA failover. The remaining release requirements include customer permissions, Git controls, fleet and storage recovery, operations and independent security review.

## Reproduce the comparison offline

Use Node 24 and the repository's pinned verification binaries. Run the following from the repository root. These commands read the saved observations and send nothing to a device.

~~~sh
node scripts/rc91-variation-audit.mjs
node --test test/rc91-variation.test.mjs test/rc91-snat-generators.test.mjs test/rc91-snat-remedies.test.mjs
python test/rc91-snat-custom-browser.py
~~~

Add `--native` to the audit after building the Rust predictor per [the validation build instructions](offline/validation/README.md). The native and browser predictions must agree for every case.
