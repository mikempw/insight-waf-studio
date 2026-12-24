# RC.91 HTTP routing checks

## Follow a request

Open **Change verification**, then **Configuration merge** and **Check HTTP routing rules**. Choose **Request path**, **Standard** and **Verify HTTP routing offline**. Open **Trace a request offline** and compare these requests on the modeled TCP listener at 198.51.100.96 port 80.

| Rule example | Host | URI | Expected model result |
| --- | --- | --- | --- |
| Request path | shop.example.invalid | /shop/cart | Shop pool |
| Request path | shop.example.invalid | /help | Main pool |
| Host and path | staff.example.invalid | /shop/cart | Main pool |
| Host and path | shop.example.invalid | /shop/cart | Shop pool |

The trace explains rule checks and the selected pool. Read the matched rule as well as the pool name. A rule may intentionally choose the same pool as the default. A broad prefix can hide a later exact match. Check unmatched paths and supplied host names before relying on a policy. The trace withholds a decision for unsupported logic. The browser does not send the sample request.

## Live deployment

The standalone editor has no device endpoint. The connected [readiness check](lib/rc47-readiness.mjs) keeps production disabled. The original journal still has two quarantined rehearsals, two missing historical plans and zero recorded dispositions. Studio can reserve the local journal. It has no proof that other management clients are excluded. Neither a matched declaration nor a modeled inverse resolves those incidents.

The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) still need appliance proof. The first operation to qualify is a bounded pool priority change under an exclusive reservation. Compare the effective state and live traffic before the change, after commit and after rollback on each VE. Include interruption, timeout and partial failure recovery. Independent review of the MCP adapter and a new release decision are still required. No other operation inherits that qualification.

## Paired merge results

The [frozen forecast](test/rc91-routes-plan.json) preceded the [observations on both original VEs](test/rc91-ve-matrix-routes.json). Both ran TMOS 17.5.1.6 build 0.0.25. The guarded verify-merge checks observed unchanged scoped state. These were validation-only checks. No live traffic, publication, commit or rollback was exercised.

| Per profile | ASM + LTM | APM + LTM |
| --- | ---: | ---: |
| Accepted with modeled inverse | 52 | 52 |
| Accepted and still under review | 20 | 20 |
| Rejected by MCPD | 38 | 38 |
| Rejected by syntax checks | 11 | 11 |
| Rejected by input checks | 2 | 2 |

Originally 210 forecasts were unknown and six predicted rejection of a declaration the VEs accepted. All six specified draft status on policies outside the Drafts folder. Studio now holds these drafts for publication review without reporting rejection. Rules with the same ordinal, repeated action identifiers or duplicate conditions can also be accepted. Ambiguous routing still requires review. The 246 post-fix outcomes agree on this known set. No general MCPD accuracy follows from that figure.

To reproduce a rejection, select **Request path** and **No HTTP**. Both devices rejected the missing HTTP profile with `010716d9`. Use **Compare a lab alternative** to check the TCP listener with HTTP restored. Both devices accepted that declaration. Each of the 51 rejected examples has a separately measured alternative on both profiles. Alternatives can change intent. Verify the full configuration and unmatched requests again.

Studio detected all 624 single-command omissions from the 104 modeled inverses. Renaming the objects preserved the forecasts for all 246 synthetic variants. These extra checks ran locally and add no new appliance observations.

## Recheck locally

With both Linux verifier builds available and `CARGO_TARGET_DIR` pointing to the advisory build directory, run the following commands from the repository root.

~~~sh
node scripts/rc91-matrix.mjs --native routes
node scripts/rc91-service-audit.mjs --native --routing
node --test test/rc91-routing*.test.mjs
python test/rc91-routing-browser.py
~~~

The [synthetic flow tests](test/rc91-routing-flow.test.mjs) exercise malformed and shadowed rules, host and URI matching, query redaction, request selection and partial restoration. A model can demonstrate a wrong route for a sample even when the declaration is valid. Only a real traffic test could establish the TMM path.
