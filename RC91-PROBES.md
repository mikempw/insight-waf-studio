# RC.91 application monitor settings

In **Change verification**, select **Configuration merge**, **Compare pool health checks and failover**, then **Monitor settings**. Choose HTTP, HTTPS or TCP and a lab profile. The HTTPS example connects to the backends on port 8443 with a server SSL profile. The incoming virtual server still listens on port 80.

Try a child timeout of 3 seconds with an inherited interval of 5 seconds. Click **Verify monitors offline**, then **Compare a lab alternative** and **Check alternative offline**. Inspect the values that changed. The original draft and its blocked verdict remain in place. If you change any text or import your own baseline, the exact lab comparison no longer applies.

## Appliance results

Two VEs on TMOS 17.5.1.6 build 0.0.25, one with ASM and LTM and one with APM and LTM, evaluated identical synthetic configurations with verify-merge. Monitored state was unchanged. The [settings run](test/rc91-ve-matrix-probes.json) and [second inventory](test/rc91-ve-matrix-cadence.json) agreed across both VEs on every outcome and diagnostic. Each VE produced the following counts.

| Input set | Accepted | Timing warning | MCPD rejected | Input rejected | Syntax rejected |
| --- | ---: | ---: | ---: | ---: | ---: |
| 108 monitor settings | 72 | 12 | 9 | 12 | 3 |
| 66 scheduling and response cases | 42 | 3 | 21 | 0 | 0 |

The original [monitor forecasts](test/rc91-probes-merge-plan.json) and [second forecasts](test/rc91-cadence-merge-plan.json) were captured before checking those inputs against either VE. Across 348 observations there were 236 unknown forecasts, including 176 missing advisory responses, and 18 disagreements. All 18 disagreements were false strict passes on inherited timing. Studio had compared only the interval and timeout explicitly present on the child.

The corrected Rust and browser forecasts match the recorded acceptance, warning or rejection category for all 348 observations on replay. The model cannot predict every appliance diagnostic. The strict verifier passed 192 accepted observations and held 36 accepted observations for zero timing or uneven schedules. All 30 timing warnings remained under review. All 90 rejections failed strict verification.

## What to correct

| Finding | Check |
| --- | --- |
| Interval equals or exceeds the timeout | Read the nearest explicit value for each field, including parent values. Choose a longer timeout and repeat verification. An adjustment warning does not establish the effective running value. |
| Transparent monitor without a fixed destination, `01070817` | Confirm the required destination and port. Test that each pool member reaches that endpoint. |
| Reversed check without a normal receive pattern, `01070367` | Supply a response pattern. Verify which response should mark the member down. |
| Recovery delay on a reversed check, `010712e8` | Remove the delay or reconsider reverse mode. Inspect the parent as well as the child. |
| Drain response without a normal receive pattern, `010712f8` | Set the normal receive pattern alongside the drain pattern. |
| Drain pattern and reverse mode, `010712f7` | Keep one behavior. Both VEs accepted an explicit empty child drain pattern that cleared an inherited value. |
| Negative seconds or port above 65535 | Use nonnegative timing and a valid service port. The VE rejected these at input or syntax validation. |

[Regression tests](test/rc91-probes-replay.test.mjs) require an alternative accepted by both VEs for each warning and rejection, with the same monitor protocol and inventory. Alternatives can change behavior. Validate them against the intended application.

## Rollback and limits

The offline replay checked removal of all created objects for the 228 accepted observations. It blocked all 1,404 tests omitting a single removal. A structural match on a held forward change keeps rollback blocked. All VE trials were validation only. Application responses, actual timing, live TMM traffic, committed restoration and HA recovery remain unverified by these trials. The two existing recovery holds remain active.

## Reproduce offline

Run from the repository root with Node.js 24 and the checked-in workers. The native comparison requires the matching Linux Rust builds.

~~~sh
node scripts/rc91-matrix.mjs --wasm probes cadence
node --test test/rc91-probes-*.test.mjs test/rc91-health-*.test.mjs
STUDIO_MONITOR_CLI=1 node --test test/rc91-probes-replay.test.mjs
python test/rc91-probes-ui-browser.py
python test/rc91-health-ui-browser.py
~~~
