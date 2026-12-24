# Insight BIG-IP Studio RC.85

Branch `rc85-review-resolution` builds on RC.84 at `2ce6ea97c323b1f134f14fc30ea2a3f0f8259760`. See [RC.84](HANDOFF-RC84.md) and [RC.83](HANDOFF-RC83.md) for the earlier scope. All changes remain local.

## Outcome

Strict WASM replay passed 993 of 1,067 historically accepted configurations, including modeled restoration. All prior passes remain. The original 92 reviews have the following outcomes. No fresh MCPD or live rollback run occurred in RC.85.

| Count | Disposition | Evidence and limits |
|---:|---|---|
| 18 | Newly verified offline | The original configuration, build and module context match an RC.46 live recovery record. The new inverse restored the synthetic baseline. |
| 29 | Operational warning | Five separately accepted alternatives address zero monitor timing, pool capacity or IPv4 rate masks. Confirm changed failover and traffic behavior. |
| 18 | Inactive or disabled WAF | Seventeen distinct active controls were accepted. Enabling protection changes behavior. Confirm blocking intent and legitimate traffic. |
| 17 | Hidden namespace | Original VE readback was unavailable. Fourteen have a passing replay in a different module context. One uses an LDAP template and two URL filters have external recovery records. Never transfer the control result. |
| 7 | Platform settings | Three follow-ups matched running state, two changes left residue and two SSLO requests were already configured. An exact generated inverse for the original baseline remains unverified. Preserve the URLDB license warning. |
| 2 | LDAP templates | Ephemeral values prevent exact offline credential replay. Test bind and recovery in an isolated directory without saving secrets. |
| 1 | Hardware | vCMP needs suitable hardware. VE evidence cannot qualify it. |

The remaining 74 are still REVIEW. The 47 alternative links are separate proposals. Each received a strict replay with generated and supplied inverse checks. In Change verification, open Qualification and use Review action to see the reason, original and alternative settings and modeled undo. No automatic edits or deployment permissions result from an alternative.

## Boundaries

The 18 new cases cover analytics, CGNAT, PEM, anti-fraud, DoS, AFM, security logging, URL categories, an isolated empty sync-only group, a partition and an application service without a template. Only the bounded fresh declarations in `offline/src/extra_recovery.rs` and `offline/src/isolated_recovery.rs` qualify. For the latter three, the isolated lab baseline contains a reserved .invalid hostname plus explicit nominal ASM and LTM settings only. This does not verify HA synchronization, member or role changes, traffic behavior, licensing or production deployment. The historical replay uses nominal provisioning as a synthetic marker for recorded modules. Customer files retain their own context.

The pinned corpus contains 1,411 distinct inputs including 337 rejected, six warning and one inconclusive outcome. No nonaccepted input passed. Leave the inconclusive iRules LX workspace case untouched. The original controller reports two quarantines, zero signed dispositions, no installed trust policy and no broker. Device writes remain disabled. Check `node scripts/rc82-preflight.mjs` as the original WSL user and retain all recovery controls.

## Reproduction and installation

Follow the RC.83 offline build and test sequence, using `node test/rc61-upgrade.mjs --rc84` for this upgrade. Focused checks include the following.

```sh
cargo test --offline --locked --manifest-path offline/Cargo.toml --test rc85_extra --test rc85_isolated
node test/qualification.mjs
node --test test/rc85-*.test.mjs test/qualification.test.mjs test/rc44-inverse.test.mjs test/rc46-evidence.test.mjs
python test/qualification-browser.py
```

466 Rust offline tests and 41 replay tests passed. The Node suite passed 675 with six privileged checks skipped and then covered in the separate 52-test privileged suite. All 72 empty and 2,258 incomplete inverses were blocked. Docker smoke, restore and upgrade drills, loopback Git and Chrome qualification checks passed.

[Local Studio](http://localhost:8080/) runs from WSL Docker image `sha256:5b22243a3cfef938c3245e86e242eea88a604c8df15dde408c2d45aeb22d8034` in `insight-studio-rc85`, using the cloned volume `insight-studio-rc85-data`. The previous installation remains stopped. The local helper `/home/mike/insight-rc85-ui/update.sh rollback` resumes RC.84 and leaves later RC.85 edits in the separate volume.
