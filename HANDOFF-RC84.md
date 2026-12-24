# Insight BIG-IP Studio RC.84

Local branch `rc84-apm-recovery` starts at RC.83 `e9641d31a3b2c15772c092b7c7dca821cdb7ec24`. See [RC.83](HANDOFF-RC83.md) for environment, regression commands and the broader corpus. This release changes offline verification. Device deployment remains disabled.

## Appliance evidence

The strict worker replay used pinned TMOS 17.5.1.6 build 0.0.25 observations and the earlier RC.46 live recovery records. No new VE request, traffic, deployment or live rollback occurred in RC.84. A successful check means the generated inverse restored the modeled baseline. Historical MCPD acceptance is scoped to the original configuration and provisioning. The rollback script still needs validation on a suitable target.

* All 949 earlier passes remain. Another 26 now have modeled restoration, giving 975 of 1,067 accepted cases. Of 92 reviews, 91 are VE cases and one is hardware only. All 337 rejections, six warnings and the inconclusive case stayed outside PASS.
* Thirty-six accepted APM observations represent 35 distinct identities. One SWG filter observation repeats. The 26 additional passes cover 20 LTM listener attachments including 16 RC.38 variants, four policy and profile pairs, and two full webtop cases. The dashboard groups these by original suite as 10 APM and 16 APM + LTM.
* Seven hidden APM namespace identities and two ephemeral LDAP templates remain held. A stored template cannot demonstrate successful authentication. Keep any real credentials outside fixtures, reports and Git.
* The 92 remaining reviews group by first finding into 37 opaque objects, 29 operational concerns, 18 inactive or disabled ASM protection cases, four APM baseline holds and four DNS scope holds. The next useful work is to link operational and protection holds to compatible corrective examples without changing customer intent or overriding the original verdict.

## Scope and reproduction

In Configure a BIG-IP, choose Browse all modules, Access Policy Manager, then Access profile or Access policy. Open the declaration example and check it offline. It uses a labeled synthetic nominal APM baseline and displays the modeled reverse commands. Editing the proposal clears the previous result. This exercise is separate from the executable change plan. The main verifier uses the actual supplied configuration and does not inject APM provisioning. Existing access objects, missing dependencies, unsupported aliases or profile settings, and incomplete or misordered recovery remain blocked. The tests cover configuration binding only. Policy publication, sign-in, access decisions, sessions and application traffic need separate qualification.

Run the RC.83 build sequence with the upgrade argument changed to `--rc83`. Focused checks use the following commands.

```sh
cargo test --offline --locked --manifest-path offline/Cargo.toml --test rc84_apm --test rc84_apm_listener
node --test test/rc29-access.test.mjs test/rc29-apm-controls.test.mjs test/rc38-apm.test.mjs test/rc84-apm.test.mjs
python test/rc84-apm-browser.py
```

The Python test needs Playwright and BROWSER set to Chrome. STUDIO_URL defaults to http://localhost:8080/. Rust passed 460 tests. The standard Node run passed 670 tests with six privilege-dependent skips. The privileged run passed 52 including those six. Docker smoke, upgrade, restore, control journal, loopback Git and Chrome desktop and mobile checks passed.

## Installed app and recovery

The local WSL container `insight-studio-rc84` uses image `sha256:e3ec0feade06cc1ac1c2abf82258cffad529c19c1140aab182bed18f6ffc0c19` and copied volume `insight-studio-rc84-data`. The original RC.83 container and volume are retained. The machine-local helper `/home/mike/insight-rc84-ui/update.sh rollback` resumes RC.83 and keeps subsequent RC.84 edits in its separate volume.

The original controller journal still has two quarantines, zero signed dispositions and no active reservation. The policy and broker are absent. Run `node scripts/rc82-preflight.mjs` as the original WSL user to verify current state. Respect the hold and preserve the original incident history.
