# Insight BIG-IP Studio RC.87

Work continues locally on `rc87-recovery-coverage`, based on [RC.86](HANDOFF-RC86.md) at `57adfd311eb8842b6aff9f8f901abec5faa8fe59`. Production deployment and appliance writes remain blocked. The attended controller and the Studio web application have different roles. The web application shows recorded results.

## Remaining 74 reviews

The strict historical ledger covers 1,067 accepted inputs. 993 pass the modeled transaction and restoration checks. The original 74 retain warnings or holds. Changing a fixture, assuming provisioning, or supplying a different prior state cannot certify the original input. The groups below are disjoint.

| Original reviews | How to reproduce the correction or investigate |
|---|---|
| 29 operational and 18 WAF | In the declaration editor for a virtual server, pool, pool monitor or WAF attachment, select Explore lab warnings. Load an example, check it offline and try its verified alternative. Repeat the check for any edited draft. The 22 distinct alternatives have modeled restoration. Confirm intent before changing monitor behavior, capacity, rate masks or WAF enforcement. |
| 17 unavailable readbacks | Inspect the qualified module mix in Qualification. Sixteen rows have separate modeled rollback controls under other provisioning, including the URL filter with nominal APM, ASM, LTM and SWG. The remaining LDAP template requires separate credential testing. None establishes readback on an unprovisioned module. |
| 7 platform | Three NTP and URL database cases have conditional recovery with exact prior settings. Inspect the required baseline and inverse in Qualification. Two first-use cases left residue in prior testing. Two SSLO examples were already enabled. Omit redundant changes. Never guess a missing prior state or disable a pre-existing module as rollback. |
| 2 credential templates | Use a controlled directory and temporary credentials to verify authentication, restoration and revocation. A template digest cannot prove a particular credential works. |
| 1 vCMP guest | Exclude from VE deployment. Guest lifecycle testing needs supported physical hardware. |

## Original controller

Both historical incidents lack saved recovery plans. The first lacks a pinned recovery authority. The second lost temporary signing keys and service proof. No historical signature can be recreated by a present-day inspection. The archived journal must remain intact. Retirement would preserve both failures and prospective review has no re-entry authority. The attended recovery adapter also needs an independent coordinator capable of issuing and rechecking the writer lock for future crash tests. A test double cannot establish this.

Use the original WSL user for the following checks. The two diagnostics exit with code 1 on an expected hold. An unreadable or inconsistent evidence set is an error.

```sh
node scripts/rc82-preflight.mjs
node scripts/disposition-check.mjs
node test/qualification.mjs
node --test test/rc87-*.test.mjs test/qualification.test.mjs
node test/rc61-upgrade.mjs --rc86
```

Follow the [attended setup](RC58.md#reproduction) using the original independent inventory digest and SSH pins. Use only the approved pair and read-only VM mapping. For a fresh run, run the RC.86 validation sequence with the pair comparison around each tool. Then call `merge-rc87-asm` and `merge-rc87-apm` via the matching MCP server scopes. Each accepts only an empty tool argument. The fixed suite uses verify-merge on temporary lab declarations. The appliance generates the LDAP substitution locally. No command or credential is accepted from the browser. Require the same recorded drift comparison before and after each suite.

Store original receipts outside Git in a private directory. The four RC.86 receipt directories are named suite0 through suite3. The two extra files are pass0.json and pass1.json, each containing compact JSON with before, report, after and recordedAt fields. Use `collect87` in [the collector](scripts/rc87-evidence.mjs) for validation. The CLI refuses to overwrite existing evidence. Never replace an earlier record to conceal a failure.

## Observed on 23 December 2026

[RC.87 appliance results](test/rc87-live.json) were captured on TMOS 17.5.1.6 build 0.0.25. The first run reproduced the pinned RC.86 outcomes. Across both runs the 149 expected outcomes comprised 125 accepted declaration checks, 20 accepted transaction dry runs and four expected invalid VLAN rejections. The declaration count includes repeated inputs on different profiles. It consists of 29 wizard examples, 47 warning cases, 22 alternatives, 21 distinct additional inputs on ASM/LTM and six APM declarations on APM/LTM. All SSH sessions were closed. No change was committed, no module was reprovisioned and no VM was modified.

The [qualification dashboard](public/qualification.mjs) maps all 74 original review records to accepted input or template digests. Fifty-three include the original module mix. Twenty-one required different provisioning. Three LDAP records used an appliance-generated temporary value and one declaration concerns vCMP. Those categories overlap. Source references are resolved by digest and module mix. Identical text can have multiple sources. Merge validation alone establishes neither live behavior nor restoration.

The final controller preflight matched the 16-row archive. Two incidents remain quarantined with zero signed decisions, no active controller reservation, no installed trust policy and no broker endpoint. Repeated read-only inspections show a software update status difference on F5BIGIP1 and a raw digest match on F5BIGIP2. No settings were altered to force agreement. The private receipts were copied outside the repository and checked against the public projection.

## Local installation and checks

[Studio](http://localhost:8080/) runs in WSL Docker as `insight-studio-rc87`, image `sha256:6d318299a885a784b21a8df58b62fe0d8029e43d04d639cc43b444205b9c8868`, using the new `insight-studio-rc87-data` volume. The installer copied and compared the stopped RC.86 data before startup. The old container and volume remain available. The local script `/home/mike/insight-rc87-ui/update.sh rollback` switches back to RC.86 and leaves subsequent RC.87 edits in its separate volume. The temporary browser server on port 8011 was removed.

Two clean builds at e568a3d reproduced the verifier, replay engine and bundled worker. The later evidence and dashboard update at ae42b0e left those binaries untouched. The installed dashboard, declaration editor, worker and evidence assets matched source. Chrome loaded the installed release, 74 case records and disabled deployment flag. Local validation included 474 Rust offline tests, 41 replay tests, 739 standard Node passes with six ownership skips covered in the 66 passing privileged checks, 17 integration checks in the clean run, upgrade from RC.86, disaster recovery, isolated approval workflow and loopback Git. Browser checks covered the wizard, full catalog, all 47 desktop correction examples, four phone-width examples, dashboard, policy editor, inbox and readiness. The catalog exercise counted 17 modeled operations, 62 held workflows and one policy-builder handoff, including a discovered task.
