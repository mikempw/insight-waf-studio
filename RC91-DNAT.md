# RC.91 destination translation on an existing service

## Which address and port would the server see?

A pool member is configured on port 8080. A TCP request arrives on port 80 or 443. The settings on the virtual server decide which parts of the destination Studio carries over to the server side.

| Translate address | Translate port | Modeled destination address | Modeled destination port |
| --- | --- | --- | --- |
| Enabled | Enabled | Member | 8080 |
| Disabled | Enabled | Original virtual address | 8080 |
| Enabled | Disabled | Member | 80 or 443 |
| Disabled | Disabled | Original virtual address | 80 or 443 |

For example, the HTTPS listener accepts traffic on port 443. Turning off port translation changes the modeled backend port from 8080 to 443 even though the pool still lists 8080. Confirm the server listens on the intended port. The example terminates client TLS and has no server SSL profile. Keeping port 443 does not add server-side encryption.

Both destination settings are separate from source translation. A destination retained on the server side requires a suitable network design, a backend able to receive it and a working return path. Studio traces each possible endpoint. It does not choose a live member, test a handshake or send packets.

## Compare acceptance with exact restoration

In **Change verification**, choose **TMSH** and **Edit an existing pool service**. Select **Destination translation · HTTPS**. Compare an incorrect undo with a change that restores both fields.

1. **Setup and edits** includes four creates followed by the edits. The exact appliance result belongs to the entire staged transaction. An incorrect undo can leave a valid configuration.
2. **Edits only** loads those four objects into a synthetic baseline and checks the modification and reversal separately. Inspect the before, proposed and restored destinations. If the original declaration omitted a field, setting it to an explicit value cannot demonstrate exact restoration.
3. **Trace a request offline** shows the modeled connection path. Compare that result with the rollback gate. A matching endpoint can conceal a change in the original declaration.

No imported baseline, isolated edit or generated inverse inherits a lab result. A syntax error can stop staging before submission. A later command cannot fix that earlier line. A missing pool can be resolved later in a staged transaction, but changing just the pool back leaves the translation settings changed.

## Two validation-only appliance trials

Both original VEs ran TMOS 17.5.1.6 build 0.0.25 under the original inspection guard. The tool checked the inventories and staged only the fixed commands in a CLI transaction. It used validate-only submission for complete batches and discarded the transaction. No temporary object was committed. The ASM/LTM and APM/LTM appliances returned identical results.

The [first forecast](test/rc91-dnat-plan.json) was committed before the [48 transactions per VE](test/rc91-ve-dnat.json). It withheld 16 decisions on each profile. All 32 issued predictions per profile matched.

| Per VE | Total | Observation |
| --- | ---: | --- |
| Accepted batch | 34 | Includes eight incorrect undos and two corrected pool references |
| TMSH syntax refusal | 12 | Command 5 was invalid or repeated a setting. No MCPD verdict for that batch |
| MCPD rejection | 2 | Missing pool, diagnostic `01020036:3` |

The updated forward forecasts match all 96 observations. For every refusal the editor compares a separate batch accepted on both VEs. Confirm that the proposed alternative preserves the intended traffic behavior.

## Offline rollback evidence

The primary trial uses the same command text on both profiles. An independent offline audit runs the 48 distinct inputs once each as complete batches and once as isolated edits. It checks the following cases.

- 32 full creations and 18 isolated edits have verified generated inverses. Eight isolated reversals leave no net change. The remaining 38 simulations are blocked or on review.
- Replaying each generated inverse with one of the four cleanup commands omitted produced 128 failures. Flipping each restored setting independently produced 24 failures. All 298 reports matched between native Rust and WebAssembly.
- As separately supplied inverses, eight correct commands restored the original service. Eight incorrect commands failed. Two more explicit reversals could not restore an absent field. These checks do not prove committed recovery.

## Renamed HTTPS service and alternate values

The [second forecast](test/rc91-dnatwords-plan.json) changed listener and member addresses, object names, and ports. Both settings were tested on a listener using 9443 and backends using 9080. The strict engine matched [all 30 outcomes per appliance](test/rc91-ve-dnatwords.json) before testing. The advisory layer initially withheld 26 decisions per appliance. It now identifies each of those staging risks.

| Tested values for each field | Result on both VEs |
| --- | --- |
| `enabled`, `disabled` | Accepted |
| `ENABLED`, `Disabled`, `enable`, `disable`, `dis` | Syntax refusal at command 5 |
| `yes`, `no`, `true`, `false`, `1`, `0`, `invalid`, `none` | Syntax refusal at command 5 |

An alternative uses one of the canonical values on the same service. It cannot infer whether the operator intended to preserve the client destination. Review both fields before copying a configuration.

## Reproduce locally

```sh
node --test test/rc91-dnat*.test.mjs
node scripts/rc91-dnat-audit.mjs --native
node scripts/rc91-dnat-rollback.mjs --native
python test/rc91-dnat-browser.py
```

These commands use the pinned local tools and the recorded validation results. They do not connect to an appliance. The two incident holds remain in place. Live traffic and committed rollback were outside these checks.
