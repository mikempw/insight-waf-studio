# DNS listener lab review in Studio 1.07

Open **Configure a BIG-IP → BIG-IP DNS / GTM → DNS listener**. Choose **Rehearse a separate UDP and TCP DNS service offline**. Select the last completed stage to see the commands for that point and the order in which Studio models recovery. The example stays separate from your draft. It never sends commands or probes to a device.

## What the example covers

The editable task proposes one UDP listener on an existing VLAN. Its default address is `192.0.2.53`. The [discarded controls](evidence/listener-107-controls.json) checked a matching proposal with its prerequisite VLAN and included negative controls. The combined create and remove check failed at submission. The [later single-listener trials](UDP-107.md) verified a separate removal after committing that exact listener on both appliances. Only the explicit fixed choice can use those results.

The lab example uses a different address, VLAN and service. It models three ordered pairs of commands on an otherwise empty isolated standalone VE running TMOS 17.5.1.6 build 0.0.25, with only GTM and LTM at nominal level. Each row below assumes the preceding pair completed. The review never offers a partial pair for execution.

| Last completed stage | Objects added in that stage | Modeled recovery back to the empty baseline |
| --- | --- | --- |
| 1. Network | Untagged VLAN on interface 1.1 and self IP `198.18.77.1/29` | Remove the self IP, then the VLAN. |
| 2. DNS records | A pool with fallback address `198.18.77.3` and A wide IP `qa.example.invalid` | Remove the wide IP and pool, then undo the network. |
| 3. UDP and TCP listeners | Two listeners on `198.18.77.6` port 53, restricted to the new VLAN | Remove the TCP and UDP listeners, then undo the records and network. |

The model checks object order against the fixed [lab commands](test/listener107-survey.mjs). It assumes the named profiles exist, interface 1.1 is free and the test inventories are empty. A partial or uncertain commit requires inspection of the actual state. The stage selector cannot determine which commands ran.

## What would qualify live deployment

On the [F5BIGIP2 test copy](evidence/listener-107-slot2.json), the endpoint was silent before and after the trial. It returned the expected address on eight UDP and eight TCP requests while both listeners were active. The running configuration and saved GTM file returned to baseline. On F5BIGIP1 the first trial stopped at readback because both listeners reported disabled address and port translation. The checker now requires both fields. The [repeat on F5BIGIP1 and the F5BIGIP2 trial](evidence/listener-107-live.json) passed all fourteen confirmations per copy. Each returned 16 expected answers and restored its running and saved state. These two Linux controller trials used the six-command service, not the single-listener draft.

The [attended lifecycle](test/listener107-lifecycle.mjs) uses isolated copies and a separate client. A paired report must include a complete, independent trial on each VE. The [receipt checks](test/listener107-receipt.mjs) require all fourteen confirmations, silence before and after, eight UDP and eight TCP answers during the test, validation of the inverse on changed state, and exact recovery including the GTM autosave. A DNS fallback answer cannot establish that an application is reachable.

Those checks alone cannot enable deployment. A controller must support three separate commits, record each confirmed state, recover safely after interruptions, verify the isolated DNS service and restore the original running and saved configuration. The offline panel has no route into controller approval or execution. It does not change the qualification of the editable form or the [1.07 tracker](VE-STATUS-107.md).

## Interrupted transactions

The [SQLite journal](lib/listener107-journal.mjs) and [workflow rehearsal](lib/listener107-workflow.mjs) model six separate commits. A pending write keeps the target reserved. A new controller instance cannot resume forward writes. A known earlier state permits recovery only after a new inverse check. An unknown state requires investigation. The [fault tests](test/listener107-journal.test.mjs) terminate the process at each journal boundary. These tests use local databases and simulated observations. No live controller route uses this rehearsal.
