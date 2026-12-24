# RC.91 paired configuration checks

On 24 December 2026 both original BIG-IP VEs ran TMOS 17.5.1.6 build 0.0.25. The reported profiles were ASM + LTM and APM + LTM. Studio compared a fixed corpus of configuration files with verify-merge on each VE. It also validated TMSH batches and discarded them. The paired guard reported unchanged state. No deployment or committed rollback was attempted.

## What matched

| New verify-merge results across both VEs | Accepted | MCPD rejection | Syntax rejection | Input rejection |
| --- | ---: | ---: | ---: | ---: |
| [Settings, backend and component tests](test/rc91-ve-matrix-state.json) | 48 | 34 | 6 | 2 |
| [Three-family tests](test/rc91-ve-matrix-triples.json) | 108 | 100 | 8 | 0 |
| Total | 156 | 134 | 14 | 2 |

Each VE checked the same 153 files. The current Rust and WASM predictors matched all 306 outcome categories, with no unresolved predictions on these files. This is a regression score after changes. The [initial settings plan](test/rc91-state-plan.json) left 12 outcomes unclassified. Both VEs accepted three literal prior values, rejected an unknown NTP field and invalid schedule status in syntax checks, and rejected analytics port 65536 at input validation. These cases now receive scoped guidance and carry no implicit recovery credit.

The [initial triple forecast](test/rc91-triples-plan.json) lacked a rule for 106 reference outcomes. The [revised forecast](test/rc91-triples-candidate.json) was recorded while the trial ran, before scoring. Only independent declarations matching tightly scoped forms qualify for the new advisory. Keep strict review whenever coverage is incomplete.

Both VEs accepted all 54 standard triples and rejected all 54 matched controls. Each control changes one family. One missing pool in the LTM + iRules + Fraud Protection example produced 01020036 on ASM + LTM and 01020056 on APM + LTM. The two diagnostics remain separate. Both VEs accepted the matching declaration with its pool. A populated backend test also confirmed that conflicting node and member addresses trigger 0107003b. Some examples replace a feature instead of repairing it. Review the difference before using an alternative.

The [earlier 4,202 observations](RC91-TRANSPORT.md) and [200 correction observations](RC91-REHEARSAL.md) also matched after rebuilding. The combined 4,708 verification observations include repeat tests. The lookup covers 2,338 distinct declaration or template keys per profile. Credential templates cannot establish an exact credentialed result.

## What the coverage means

The 54 selected triples cover all 153 pairs among 18 example families with a third family present. Every family occurs nine times. These are configuration co-declarations. Only the tested relationships, such as a virtual referencing a declared pool, were exercised. The devices did not run service traffic, provision additional modules or test every object, setting or dependency. An accepted configuration may still fail in TMM, lack a license or have no reachable backend.

The separate [synthetic sweep](scripts/rc91-triple-sweep.mjs) covers all 816 unordered reference triples and 1,531 negative variants on each modeled profile. Across profiles 3,030 parseable negatives triggered a rejection risk and 32 duplicate virtual declarations were blocked before prediction. All 4,694 native and WASM results agreed. This sweep supplies no additional appliance observations.

## Prior values and rollback

[Readback and discard evidence](test/rc91-ve-prior.json) covers an NTP server, URL database download schedule and analytics export settings. For each setting each VE accepted a forward batch, the inverse by itself and the combined batch, for 18 discarded validation trials. Both VEs reported an empty NTP stanza and absent schedule and analytics stanzas. Effective values matched the tested literals. Restoring effective fields might leave a new stanza. The model therefore requires an explicit prior for these setting rehearsals. Missing and empty inputs, mixed contexts and wrong inverses stay blocked.

The UI rehearsed 137 accepted strict reviews in the two new suites, including repeats. Of these, 107 restored the original modeled object list without clearing the strict hold. Six used explicit synthetic prior settings. Six literal settings and 18 proposals involving first SSLO provisioning still lacked the required prior. A component-only undo leaves the provisioning change behind. Use **Check component only** to explicitly narrow the draft and run a fresh check. Both VEs accepted the 17 components and rejected their controls. No SSLO level was changed.

The existing [recovery review](RC91-RECOVERY-REVIEWS.md) and device quarantines remain separate. These results do not establish committed recovery, TMM behavior or production eligibility.

## Reproduce without a device

Use Node.js 24, the pinned Linux verifier binaries and the Rust build prerequisites in [Studio Offline](STUDIO-OFFLINE.md). The commands below read archived observations and exercise current engines. They need no credentials.

~~~sh
bash offline/validation/build.sh
node scripts/rc91-matrix.mjs --native
node scripts/rc91-remedy-index.mjs --native
node scripts/rc91-state-index.mjs --native
node scripts/rc91-extended-index.mjs --native
node scripts/rc91-prior-replay.mjs --native
node scripts/rc91-triple-sweep.mjs --native
node scripts/rc91-rehearsal-audit.mjs --native
node --test test/rc91-{extended,component,prior*,triple*,ldap-boundary,sslo-omission}.test.mjs
~~~

Use the six `-state` downloads in the [RC.91 prerelease](https://github.com/mikempw/insight-waf-studio/releases/tag/v1.0.0-rc.91). Earlier builds and their checksums remain available.
